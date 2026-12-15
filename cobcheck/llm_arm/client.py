"""
cobcheck/llm_arm/client.py
─────────────────────────────
Groq calls for the LLM arms.

`call_groq_json` is the single place that talks to Groq: it sends one
system + user message pair, expects a JSON array back, and retries on
transient errors. Every LLM arm goes through it, so all arms share the
same settings (GROQ_SETTINGS), which are also written into each arm's
output metadata.

`call_groq_for_rule` is the LLM-only arm's per-obligation wrapper.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Optional

from .codebook import CodebookEntry, build_system_prompt

logger = logging.getLogger("cobcheck.llm_arm")

# Settings shared by every Groq call. Recorded in arm outputs (brief: "model
# and settings are recorded").
GROQ_SETTINGS = {
    "temperature": 0.0,
    "max_tokens": 6000,
    "reasoning_effort": "low",
}

_TRANSIENT_MARKERS = (
    "429", "rate limit", "timeout", "timed out",
    "empty response", "503", "502", "500", "overloaded", "connection",
)


class LlmArmCallError(Exception):
    pass


def _strip_fences(reply: str) -> str:
    reply = reply.strip()
    if reply.startswith("```"):
        reply = reply.strip("`").strip()
        if reply.lower().startswith("json"):
            reply = reply[4:].strip()
    return reply


def call_groq_json(
    system_prompt: str,
    user_msg: str,
    api_key: str,
    model: str,
    tag: str = "",
    max_retries: int = 4,
    base_wait: float = 10.0,
) -> list[dict]:
    """
    Send one request and return the parsed JSON array.

    Raises LlmArmCallError if the request cannot be completed: callers
    must record that as a failure, never as "zero findings".
    """
    try:
        from groq import Groq  # type: ignore
    except ImportError as exc:
        raise LlmArmCallError("groq package not installed") from exc

    client = Groq(api_key=api_key)
    last_exc: Optional[Exception] = None

    for attempt in range(1, max_retries + 1):
        try:
            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_msg},
                ],
                **GROQ_SETTINGS,
            )
            reply = _strip_fences(response.choices[0].message.content or "")
            if not reply:
                raise LlmArmCallError(f"{tag}: empty response body")

            try:
                data = json.loads(reply)
            except json.JSONDecodeError:
                # Log the raw reply: a malformed body is otherwise
                # indistinguishable from a genuine parse failure.
                logger.error("%s: unparseable JSON (attempt %d/%d), raw: %r",
                             tag, attempt, max_retries, reply[:500])
                raise

            if not isinstance(data, list):
                raise LlmArmCallError(
                    f"{tag}: expected a JSON array, got {type(data).__name__}")
            return data

        except json.JSONDecodeError as exc:
            last_exc = exc
        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            if not any(tok in msg for tok in _TRANSIENT_MARKERS):
                # Bad key, unknown model, wrong shape: retrying won't help.
                raise LlmArmCallError(f"{tag}: {exc}") from exc

        if attempt < max_retries:
            wait = base_wait * (2 ** (attempt - 1))
            logger.warning("%s: attempt %d/%d failed (%s), retrying in %.0fs",
                           tag, attempt, max_retries, last_exc, wait)
            time.sleep(wait)

    raise LlmArmCallError(f"{tag}: gave up after {max_retries} attempts: {last_exc}")


def call_groq_for_rule(
    entry: CodebookEntry,
    source_bundle: str,
    api_key: str,
    model: str,
    max_retries: int = 4,
    base_wait: float = 10.0,
) -> list[dict]:
    """LLM-only arm: decide one obligation over one source bundle."""
    user_msg = (
        "COBOL source (copybooks already expanded inline):\n\n"
        f"{source_bundle}\n\n"
        f"Decide obligation {entry.rule_id} over every personal-data field "
        "you can identify in this source."
    )
    return call_groq_json(
        build_system_prompt(entry), user_msg, api_key, model,
        tag=entry.rule_id, max_retries=max_retries, base_wait=base_wait,
    )
