"""
cobcheck/llm_arm/client.py
─────────────────────────────
The one place every LLM arm talks to a model.

Two backends, chosen once per run with `configure_backend`:
  - "groq":  Groq API (groq SDK), settings GROQ_SETTINGS.
  - "local": an OpenAI-compatible server such as vLLM serving a local
             model (POST {base_url}/chat/completions over httpx), settings
             LOCAL_SETTINGS. No API key needed.

`call_llm_json` sends one system + user message pair, expects a JSON array
back, and retries transient errors (rate limits, timeouts, server errors,
malformed JSON). It raises LlmArmCallError when a request cannot be
completed: callers record that as a failure, never as "zero findings".

`backend_info` describes the active backend for the output metadata
(decision D2: model, settings and prompt version are recorded in every
output); for a local server it also records what the server reports about
itself (model id, root path, max context length, server version).

`call_groq_json` is the old name of `call_llm_json`, kept for callers.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Optional

from .codebook import CodebookEntry, SYSTEM_PROMPT, build_rule_prompt

logger = logging.getLogger("cobcheck.llm_arm")

GROQ_SETTINGS = {
    "temperature": 0.0,
    "max_tokens": 6000,
    "reasoning_effort": "low",
}

# Local OpenAI-compatible server (vLLM). No reasoning_effort (not a
# reasoning model); a fixed seed for repeatable sampling.
LOCAL_SETTINGS = {
    "temperature": 0.0,
    "max_tokens": 6000,
    "seed": 0,
}

# A local reply cut off at max_tokens (finish_reason "length") is resent once
# with this larger budget. Not part of the cache key: the first budget is.
LOCAL_RETRY_MAX_TOKENS = 16000

DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_LOCAL_URL = "http://127.0.0.1:8000/v1"

_TRANSIENT_MARKERS = (
    "429", "rate limit", "timeout", "timed out",
    "empty response", "503", "502", "500", "504", "overloaded", "connection",
)

_BACKEND = {"provider": "groq", "base_url": None}
_SERVER_INFO_CACHE: dict = {}
_lock = threading.Lock()


class LlmArmCallError(Exception):
    pass


# ─── Backend selection ─────────────────────────────────────────────────────

def configure_backend(provider: str = "groq", base_url: Optional[str] = None) -> None:
    if provider not in ("groq", "local"):
        raise ValueError(f"unknown LLM provider {provider!r} (groq | local)")
    _BACKEND["provider"] = provider
    _BACKEND["base_url"] = (base_url or DEFAULT_LOCAL_URL).rstrip("/") if provider == "local" else None
    _SERVER_INFO_CACHE.clear()


def provider() -> str:
    return _BACKEND["provider"]


def needs_api_key() -> bool:
    return _BACKEND["provider"] == "groq"


def active_settings() -> dict:
    return dict(GROQ_SETTINGS if _BACKEND["provider"] == "groq" else LOCAL_SETTINGS)


def _local_get(path: str):
    import httpx
    base = _BACKEND["base_url"]
    url = base + path if path.startswith("/") else path
    r = httpx.get(url, timeout=10)
    r.raise_for_status()
    return r.json()


def local_server_info() -> dict:
    """What the local server says about itself (cached per run; {} if unreachable)."""
    with _lock:
        if _SERVER_INFO_CACHE:
            return dict(_SERVER_INFO_CACHE)
        info: dict = {}
        try:
            models = _local_get("/models").get("data", [])
            info["models"] = [
                {k: m.get(k) for k in ("id", "root", "max_model_len", "owned_by") if k in m}
                for m in models
            ]
        except Exception as exc:                       # recorded, not fatal here
            info["error"] = f"/models: {exc}"
        try:
            root = re.sub(r"/v1$", "", _BACKEND["base_url"] or "")
            info["server_version"] = _local_get(root + "/version").get("version")
        except Exception:
            info["server_version"] = None
        _SERVER_INFO_CACHE.update(info)
        return dict(info)


def resolve_model(model: Optional[str]) -> str:
    """The model to use: the one given, else the backend's default
    (Groq: gpt-oss-120b; local: the single model the server serves)."""
    if model:
        return model
    if _BACKEND["provider"] == "groq":
        return DEFAULT_GROQ_MODEL
    models = local_server_info().get("models") or []
    if len(models) != 1:
        raise LlmArmCallError(
            f"cannot pick a model from the local server at {_BACKEND['base_url']} "
            f"(it lists {len(models)}); pass --llm-model")
    return models[0]["id"]


def backend_info(model: str) -> dict:
    """Backend description for output metadata."""
    d = {"provider": _BACKEND["provider"], "model": model, "settings": active_settings()}
    if _BACKEND["provider"] == "local":
        d["base_url"] = _BACKEND["base_url"]
        d["server"] = local_server_info()
    return d


# ─── Reply parsing ─────────────────────────────────────────────────────────

def _strip_fences(reply: str) -> str:
    reply = reply.strip()
    if reply.startswith("```"):
        reply = reply.strip("`").strip()
        if reply.lower().startswith("json"):
            reply = reply[4:].strip()
    return reply


class ReplyTruncated(RuntimeError):
    """The server stopped the reply at max_tokens; .content holds what came."""

    def __init__(self, content: str):
        super().__init__("reply truncated at max_tokens")
        self.content = content


class Answers(list):
    """A parsed answer list; .truncated is True when it was salvaged from a
    reply cut off at max_tokens (only the complete objects are kept)."""
    truncated = False


def salvage_json_objects(reply: str) -> list:
    """The complete top-level objects of a JSON array cut off mid-way."""
    text = _strip_fences(reply)
    start = text.find("[")
    if start < 0:
        return []
    dec = json.JSONDecoder()
    out, i = [], start + 1
    while True:
        while i < len(text) and text[i] in " \t\r\n,":
            i += 1
        if i >= len(text) or text[i] != "{":
            break
        try:
            obj, i = dec.raw_decode(text, i)
        except json.JSONDecodeError:
            break
        out.append(obj)
    return out


def parse_json_array(reply: str) -> list:
    """The JSON array in a model reply. Accepts a bare array, an array inside
    fences or surrounded by prose, an object wrapping one array (e.g.
    {"findings": [...]}), or a single finding object. Raises ValueError."""
    text = _strip_fences(reply)
    candidates = [text]
    i, j = text.find("["), text.rfind("]")
    if 0 <= i < j:
        candidates.append(text[i:j + 1])
    i, j = text.find("{"), text.rfind("}")
    if 0 <= i < j:
        candidates.append(text[i:j + 1])
    for c in candidates:
        try:
            data = json.loads(c)
        except json.JSONDecodeError:
            continue
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            lists = [v for v in data.values() if isinstance(v, list)]
            if len(lists) == 1:
                return lists[0]
            if "pii_field" in data:
                return [data]
            if not data:
                return []
    raise ValueError("no JSON array in reply")


# ─── Sending ───────────────────────────────────────────────────────────────

def _send_groq(system_prompt: str, user_msg: str, api_key: str, model: str) -> str:
    try:
        from groq import Groq  # type: ignore
    except ImportError as exc:
        raise LlmArmCallError("groq package not installed") from exc
    response = Groq(api_key=api_key).chat.completions.create(
        model=model,
        messages=[{"role": "system", "content": system_prompt},
                  {"role": "user", "content": user_msg}],
        **GROQ_SETTINGS,
    )
    return response.choices[0].message.content or ""


def _send_local(system_prompt: str, user_msg: str, api_key: str, model: str,
                max_tokens: Optional[int] = None) -> str:
    import httpx
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    settings = dict(LOCAL_SETTINGS)
    if max_tokens:
        settings["max_tokens"] = max_tokens
    try:
        r = httpx.post(
            _BACKEND["base_url"] + "/chat/completions",
            json={"model": model,
                  "messages": [{"role": "system", "content": system_prompt},
                               {"role": "user", "content": user_msg}],
                  **settings},
            headers=headers, timeout=httpx.Timeout(1800.0, connect=10.0),
        )
    except httpx.TimeoutException as exc:
        raise RuntimeError(f"timeout: {exc}") from exc
    except httpx.TransportError as exc:
        raise RuntimeError(f"connection error: {exc}") from exc
    if r.status_code != 200:
        # 429/5xx are retried (markers); 400 (e.g. prompt longer than the
        # server's context) is not.
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:300]}")
    choice = r.json()["choices"][0]
    content = choice["message"].get("content") or ""
    if choice.get("finish_reason") == "length":
        raise ReplyTruncated(content)
    return content


def call_llm_json(
    system_prompt: str,
    user_msg: str,
    api_key: str,
    model: str,
    tag: str = "",
    max_retries: int = 4,
    base_wait: float = 10.0,
    max_wait: float = 120.0,
) -> list[dict]:
    """Send one request to the active backend and return the parsed JSON array."""
    send = _send_groq if _BACKEND["provider"] == "groq" else _send_local
    last_exc: Optional[Exception] = None

    for attempt in range(1, max_retries + 1):
        try:
            try:
                reply = send(system_prompt, user_msg, api_key, model)
            except ReplyTruncated as cut:
                # Temperature 0: resending the same request gives the same cut.
                # Resend once with a larger budget; if that is cut too, keep
                # the complete objects and mark the answer truncated.
                logger.warning("%s: reply cut at max_tokens, resending with %d",
                               tag, LOCAL_RETRY_MAX_TOKENS)
                try:
                    reply = send(system_prompt, user_msg, api_key, model,
                                 max_tokens=LOCAL_RETRY_MAX_TOKENS)
                except ReplyTruncated as cut2:
                    answers = Answers(salvage_json_objects(cut2.content))
                    answers.truncated = True
                    logger.warning("%s: reply cut again; kept %d complete answers",
                                   tag, len(answers))
                    return answers
            if not reply.strip():
                raise RuntimeError(f"{tag}: empty response body")
            try:
                return parse_json_array(reply)
            except ValueError as exc:
                # Log the whole raw reply: a malformed body is otherwise
                # indistinguishable from a genuine parse failure.
                logger.error("%s: unparseable JSON (attempt %d/%d), raw: %r",
                             tag, attempt, max_retries, reply)
                # A finished reply that is an array with one broken item (a
                # stray quote, a trailing comma): temperature 0 repeats it on
                # every retry, so keep its complete items and mark the answer
                # (reported with the truncated answers).
                salvaged = salvage_json_objects(reply)
                if salvaged:
                    answers = Answers(salvaged)
                    answers.truncated = True
                    logger.warning("%s: invalid JSON in a finished reply; kept %d "
                                   "complete answers", tag, len(answers))
                    return answers
                last_exc = exc
        except LlmArmCallError:
            raise
        except Exception as exc:
            last_exc = exc
            msg = str(exc).lower()
            if not any(tok in msg for tok in _TRANSIENT_MARKERS):
                # Bad key, unknown model, prompt too long: retrying won't help.
                raise LlmArmCallError(f"{tag}: {exc}") from exc

        if attempt < max_retries:
            wait = min(max_wait, base_wait * (2 ** (attempt - 1)))
            logger.warning("%s: attempt %d/%d failed (%s), retrying in %.0fs",
                           tag, attempt, max_retries, last_exc, wait)
            time.sleep(wait)

    raise LlmArmCallError(f"{tag}: gave up after {max_retries} attempts: {last_exc}")


call_groq_json = call_llm_json          # old name


def build_rule_user_message(entry: CodebookEntry, source_bundle: str) -> str:
    """Program first, rule last: the 11 requests for one program share a prefix."""
    return ("COBOL source (copybooks already expanded inline):\n\n"
            f"{source_bundle}\n\n{build_rule_prompt(entry)}")


def call_groq_for_rule(
    entry: CodebookEntry,
    source_bundle: str,
    api_key: str,
    model: str,
    max_retries: int = 8,
    base_wait: float = 10.0,
    system_prompt: Optional[str] = None,
) -> list[dict]:
    """Decide one obligation over one program bundle (any backend; llm-only and hybrid).

    Retries transient errors up to *max_retries* times with capped exponential
    back-off (10, 20, 40, 80, 120, ... s); raises LlmArmCallError when the
    call cannot be completed.
    """
    return call_llm_json(
        system_prompt or SYSTEM_PROMPT, build_rule_user_message(entry, source_bundle), api_key, model,
        tag=entry.rule_id, max_retries=max_retries, base_wait=base_wait,
    )
