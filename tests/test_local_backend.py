"""
Local OpenAI-compatible backend (vLLM) for the LLM arms, and the 2.4
llm-flow-only completeness rules. The HTTP server is faked: httpx.get and
httpx.post are replaced, no model and no network are used.
"""

import json
from pathlib import Path

import httpx
import pytest

from cobcheck.llm_arm import client, flow_runner, runner
from cobcheck.llm_arm.client import LlmArmCallError

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = str(ROOT / "testbeds" / "sample")
MODEL = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"


class FakeServer:
    """Answers /models, /version and /chat/completions like vLLM."""

    def __init__(self, replies=None, models=(MODEL,)):
        self.replies = list(replies or [])      # each: (status, content) or callable(body)
        self.models = list(models)
        self.posts = []

    def get(self, url, timeout=None):
        if url.endswith("/v1/models"):
            data = {"data": [{"id": m, "root": "/models/" + m, "max_model_len": 98304,
                              "owned_by": "vllm"} for m in self.models]}
        elif url.endswith("/version"):
            data = {"version": "0.9.9"}
        else:
            return httpx.Response(404, request=httpx.Request("GET", url))
        return httpx.Response(200, json=data, request=httpx.Request("GET", url))

    def post(self, url, json=None, headers=None, timeout=None):
        self.posts.append(json)
        reply = self.replies.pop(0) if self.replies else (200, "[]")
        if callable(reply):
            reply = reply(json)
        status, content, *rest = reply          # optional third item: finish_reason
        finish = rest[0] if rest else "stop"
        req = httpx.Request("POST", url)
        if status != 200:
            return httpx.Response(status, text=str(content), request=req)
        return httpx.Response(200, request=req, json={
            "choices": [{"message": {"role": "assistant", "content": content},
                         "finish_reason": finish}]})


@pytest.fixture
def server(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(client.time, "sleep", lambda s: None)
    s = FakeServer()
    monkeypatch.setattr(httpx, "get", s.get)
    monkeypatch.setattr(httpx, "post", s.post)
    client.configure_backend("local", "http://127.0.0.1:8000/v1/")
    yield s
    client.configure_backend("groq")


# ─── Backend ───────────────────────────────────────────────────────────────

def test_local_backend_settings_model_and_metadata(server):
    assert client.provider() == "local" and not client.needs_api_key()
    assert "reasoning_effort" not in client.active_settings()
    assert client.resolve_model(None) == MODEL
    info = client.backend_info(MODEL)
    assert info["base_url"] == "http://127.0.0.1:8000/v1"
    assert info["server"]["server_version"] == "0.9.9"
    assert info["server"]["models"][0]["max_model_len"] == 98304


def test_model_must_be_named_when_server_lists_several(server):
    server.models = ["a", "b"]
    client.configure_backend("local", "http://127.0.0.1:8000/v1")
    with pytest.raises(LlmArmCallError):
        client.resolve_model(None)
    assert client.resolve_model("b") == "b"


def test_groq_is_the_default_backend():
    client.configure_backend("groq")
    assert client.needs_api_key() and client.resolve_model(None) == client.DEFAULT_GROQ_MODEL
    assert client.active_settings() == client.GROQ_SETTINGS


def test_local_request_retries_server_errors_and_parses_prose(server):
    server.replies = [(503, "busy"), (200, "Here you go:\n```json\n[{\"pii_field\": \"X\"}]\n```")]
    assert client.call_llm_json("s", "u", "", MODEL, tag="t") == [{"pii_field": "X"}]
    body = server.posts[-1]
    assert body["model"] == MODEL and body["temperature"] == 0.0 and body["seed"] == 0
    assert [m["role"] for m in body["messages"]] == ["system", "user"]


def test_local_prompt_too_long_fails_without_retry(server):
    server.replies = [(400, "This model's maximum context length is 98304 tokens")]
    with pytest.raises(LlmArmCallError):
        client.call_llm_json("s", "u", "", MODEL, tag="t")
    assert len(server.posts) == 1


def test_unparseable_reply_is_retried_then_fails(server):
    server.replies = [(200, "no json here")] * 3
    with pytest.raises(LlmArmCallError):
        client.call_llm_json("s", "u", "", MODEL, tag="t", max_retries=3)
    assert len(server.posts) == 3


@pytest.mark.parametrize("reply,expected", [
    ("[]", []),
    ('{"findings": [{"pii_field": "A"}]}', [{"pii_field": "A"}]),
    ('{"pii_field": "A", "verdict": "VIOLATION"}', [{"pii_field": "A", "verdict": "VIOLATION"}]),
    ('Result: [{"pii_field": "A"}] done.', [{"pii_field": "A"}]),
    ("{}", []),
])
def test_parse_json_array(reply, expected):
    assert client.parse_json_array(reply) == expected


# ─── Arms on the local backend ─────────────────────────────────────────────

def test_llm_only_runs_on_local_backend_without_key(server):
    rep = runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=["R1"])
    md = rep["metadata"]
    assert md["complete"] and md["provider"] == "local" and md["model"] == MODEL
    assert md["backend"]["server"]["server_version"] == "0.9.9"
    assert len(server.posts) == 2


def test_cache_separates_providers(server):
    e = runner.CODEBOOK["R1"]
    k_local = runner.cache_key(MODEL, e, "B")
    client.configure_backend("groq")
    assert runner.cache_key(MODEL, e, "B") != k_local


def _flow(**kw):
    f = {"pii_field": "CUST-NAME", "pii_category": "name", "source_line": 10,
         "sink_line": 30, "sink_kind": "logging", "flow_path": [], "evidence": "e"}
    f.update(kw)
    return f


def test_flow_only_failed_program_makes_run_incomplete_and_rerun_retries_it(server):
    def reply(body):
        user = body["messages"][1]["content"]
        if user.startswith("===== PROGRAM: PROGB "):
            return (400, "too long")
        return (200, json.dumps([_flow()]))
    server.replies = [reply, reply]
    rep = flow_runner.run_llm_flow_only_arm([SAMPLE], [SAMPLE])
    assert rep["complete"] is False and rep["failed"] == ["PROGB.cbl"]
    assert rep["requests"] == {"total": 2, "sent": 1, "cached": 0, "failed": 1}
    assert rep["provider"] == "local" and rep["prompt_version"] == "flow-v2"

    server.posts.clear()
    server.replies = [(200, "[]")]
    rep = flow_runner.run_llm_flow_only_arm([SAMPLE], [SAMPLE])
    assert len(server.posts) == 1 and rep["complete"]
    assert rep["requests"]["cached"] == 1 and rep["total_flows"] == 1


def test_flow_only_copybook_references(server, tmp_path):
    src = tmp_path / "sys"
    src.mkdir()
    (src / "CUSTREC.cpy").write_text(
        "       01  CUST-REC.\n           05  CUST-NAME   PIC X(30).\n", encoding="latin-1")
    (src / "PROGC.cbl").write_text(
        "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. PROGC.\n"
        "       DATA DIVISION.\n       WORKING-STORAGE SECTION.\n       COPY CUSTREC.\n"
        "       PROCEDURE DIVISION.\n           DISPLAY CUST-NAME.\n           GOBACK.\n",
        encoding="latin-1")
    server.replies = [(200, json.dumps([_flow(source_line="CUSTREC:2", sink_line=7),
                                        _flow(source_line=5, sink_line="CUSTREC:1")]))]
    rep = flow_runner.run_llm_flow_only_arm([str(src)], [str(src)])
    f1, f2 = rep["flows"]
    assert (f1["source_copybook"], f1["source_line"], f1["sink_line"]) == ("CUSTREC", 2, 7)
    assert f1["source_copybook_path"].endswith("CUSTREC.cpy")
    assert f2["sink_line"] == 0 and (f2["sink_copybook"], f2["sink_copybook_line"]) == ("CUSTREC", 1)


def test_flow_only_workers_keep_program_order(server):
    server.replies = [lambda b: (200, json.dumps([_flow(evidence=b["messages"][1]["content"][:30])]))] * 2
    rep = flow_runner.run_llm_flow_only_arm([SAMPLE], [SAMPLE], workers=2)
    assert [f["analysed_program"] for f in rep["flows"]] == ["PROGA", "PROGB"]


# ─── Replies cut at max_tokens ─────────────────────────────────────────────

CUT = '[{"verdict": "VIOLATION", "pii_field": "A"}, {"verdict": "VIOLATION", "pii_field": "B"}, {"verdict": "VIO'


def test_salvage_keeps_only_complete_objects():
    assert [f["pii_field"] for f in client.salvage_json_objects(CUT)] == ["A", "B"]
    assert client.salvage_json_objects("no array here") == []


def test_cut_reply_is_resent_once_with_larger_budget(server):
    server.replies = [(200, CUT, "length"), (200, '[{"verdict": "VIOLATION", "pii_field": "A"}]')]
    out = client.call_llm_json("sys", "user", "", MODEL, tag="R3")
    assert [f["pii_field"] for f in out] == ["A"] and not getattr(out, "truncated", False)
    assert server.posts[0]["max_tokens"] == client.LOCAL_SETTINGS["max_tokens"]
    assert server.posts[1]["max_tokens"] == client.LOCAL_RETRY_MAX_TOKENS
    assert len(server.posts) == 2


def test_cut_twice_keeps_complete_answers_and_is_reported(server):
    server.replies = [lambda body: (200, CUT, "length")] * 40
    out = runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=["R1"], api_key=None, model=MODEL)
    md = out["metadata"]
    assert md["complete"] and md["requests"]["failed"] == 0
    assert md["truncated_answers"] and all(t.endswith(":R1") for t in md["truncated_answers"])
    assert md["truncation_retry_max_tokens"] == client.LOCAL_RETRY_MAX_TOKENS
    assert {v.pii_field for v in out["violations"]} == {"A", "B"}
    # a rerun reads the cache and still reports the truncation, with no request sent
    n = len(server.posts)
    again = runner.run_llm_only_arm([SAMPLE], [SAMPLE], rules=["R1"], api_key=None, model=MODEL)
    assert len(server.posts) == n
    assert again["metadata"]["truncated_answers"] == md["truncated_answers"]


BROKEN = ('[{"pii_field": "A", "sink_line": 1}, {"pii_field": "B", "sink_line": 2}, '
          '{"pii_field": "C", "evidence": "DISPLAY "SSN" X"}]')


def test_finished_reply_with_a_broken_item_keeps_complete_items(server):
    server.replies = [(200, BROKEN)]
    out = client.call_llm_json("s", "u", "", MODEL, tag="t")
    assert [f["pii_field"] for f in out] == ["A", "B"] and out.truncated
    assert len(server.posts) == 1


def test_flow_only_broken_reply_is_kept_and_reported(server):
    server.replies = [lambda body: (200, BROKEN)] * 4
    rep = flow_runner.run_llm_flow_only_arm([SAMPLE], [SAMPLE])
    assert rep["complete"] and rep["requests"]["failed"] == 0
    assert len(rep["truncated_answers"]) == 2
