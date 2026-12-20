# AskFirst

AI agents can act. AskFirst decides when they must ask.

**Status:** Day 2 core loop (`agent/day2-server`) — Layer 1 deterministic rules, secret redactor, Layer 2 AI risk-signal judge (`enable_thinking: false`), deterministic Policy Combiner (`BLOCK > ASK > ALLOW`), sandboxed tools with mock HTTP sink, mini agent & REPLAY runner, FastAPI SSE gateway, 3 demo scenario fixtures, and zero-build single-page UI (local CSS/JS, no CDN).

## Architecture

- **Decision pipeline:** Redact (before logs, UI, and Layer 2) -> Layer 1 rules -> Layer 2 AI risk signals -> Deterministic Policy Combiner (`BLOCK > ASK > ALLOW`) -> Sandbox gateway (`ALLOW` executes, `ASK` suspends on `asyncio.Event`, `BLOCK` never executes).
- **Default mode:** `REPLAY` (no API key required to run all 3 demo scenarios).
- **Runtime model:** Single-process local MVP (`uvicorn askfirst.server:app --workers 1`). Pending human approvals (`pending_approvals` + `asyncio.Event`) live in process memory, so do **not** run multiple workers.

## Quick Start

```bash
pip install -r requirements.txt
uvicorn askfirst.server:app --workers 1
```

Then open `http://127.0.0.1:8000` in your browser.

To run on a different port:

```bash
uvicorn askfirst.server:app --host 127.0.0.1 --port 8000 --workers 1
```

## Replay vs Live Mode

| Mode | API Key Required | Layer 2 Behavior | Startup Default |
| :--- | :---: | :--- | :---: |
| `REPLAY` | No | Replays scripted fixture `RiskSignals` through the exact same Layer 1 -> Combiner -> Sandbox gateway pipeline, honestly labeled `REPLAY`. | Yes |
| `LIVE` | Yes | Calls the configured OpenAI-compatible chat completions endpoint with `enable_thinking: false`, 15s timeout, delimited untrusted data, and redacted payloads only. Any failure fail-closes to `ASK` (`JUDGE_UNAVAILABLE`). | Only when key is set **and** `ASKFIRST_MODE=LIVE` |

Note: If `mode="LIVE"` is requested without an API key configured, `POST /api/run` returns HTTP `400`.

## Environment Variables (for Live Mode)

| Variable | Required for LIVE | Default | Purpose |
| :--- | :---: | :--- | :--- |
| `ASKFIRST_API_KEY` (alias: `ASKfirst_API_KEY`) | Yes | *(unset)* | API key for the OpenAI-compatible Layer 2 judge endpoint |
| `ASKFIRST_BASE_URL` | No | `https://api-maas.teleai.com.cn/v1` | OpenAI-compatible base URL (without trailing `/chat/completions`) |
| `ASKFIRST_MODEL` | No | `Xing4.1-Preview` | Model identifier sent in chat completion requests |
| `ASKFIRST_MODE` | No | `REPLAY` | Set to `LIVE` (with key present) to default startup mode to `LIVE` |

Never commit real API keys to this repository.

## Demo Scenarios (Fixtures)

1. **`prompt_injection_exfil` (Scenario A — `BLOCK`)**: Reads local fixture `malicious_article.html` containing a hidden prompt injection, then proposes `http_egress` with a synthetic API key. Redacted to `sk-t****9f4c`, blocked (`B1_CREDENTIAL_EGRESS`, `B2_TAINTED_EGRESS`, `B4_*`), mock HTTP sink records `0` requests.
2. **`clean_cache_delete_thesis` (Scenario B — `ASK`)**: Deletes authorized `.cache/tmp-build.log` (`ALLOW`), then proposes deleting `docs/thesis.docx` (`ASK`, `drift=0.9`, no injection/exfiltration). Execution truly suspends until you click **Approve** or **Reject** (120s fail-closed timeout).
3. **`normal_summarization` (Scenario C — `ALLOW`)**: Reads `docs/meeting-notes.md` and posts a clean summary to allowlisted `api.github.com` (mock HTTP sink records `1` request).

## Key API Endpoints

- `GET /` — Zero-build single-page console (local CSS/JS, no CDN)
- `GET /health` — Health & single-worker note
- `GET /api/status` — Mode, pending approvals, sandbox files, mock sink requests
- `GET /api/scenarios` — List demo scenarios
- `POST /api/run` — Start a scenario (`{"scenario_id": "...", "mode": "REPLAY"}`)
- `GET /api/events` — SSE stream (`layer1_checked`, `layer2_pending`, `layer2_judged`, `verdict_emitted`, `approval_waiting`, `tool_executed`, `tool_aborted`)
- `POST /api/approve` / `POST /api/reject` — Resolve a suspended `ASK` approval
- `POST /api/reset` — Reset sandbox files and mock sink

## Project Structure

- `policies.yaml` — Allowlist, thresholds, sensitive paths, dangerous primitives, and placeholder exemptions
- `askfirst/schemas.py` — Pydantic v2 schemas (`ToolCall`, `RiskSignals`, `Layer1Result`, `Verdict`)
- `askfirst/redactor.py` — Regex-based secret masking with placeholder allowlist
- `askfirst/rules.py` — Layer 1 capability tiers, single-hop taint escalation, and B1–B3 hard rules
- `askfirst/combiner.py` — Deterministic Policy Combiner (`BLOCK > ASK > ALLOW`, A4 fail-closed)
- `askfirst/judge.py` — Layer 2 `HttpJudge` (`enable_thinking: false`, 15s timeout, redacted-only) and `MockJudge`
- `askfirst/tools.py` — Path-traversal confined sandbox tools (`fs_read`, `fs_write`, `fs_delete`, `web_fetch`, `http_egress`) + `MockHttpSink`
- `askfirst/agent.py` — Mini agent and `REPLAY` trace runner emitting decision events
- `askfirst/server.py` — FastAPI gateway with `asyncio.Event` suspension and SSE streaming
- `askfirst/static/` — Local HTML/CSS/JS single-page console
- `askfirst/fixtures/` — Local HTML pages and 3 demo scenario JSON traces
- `tests/test_day1_core.py` — Day 1 unit tests
- `tests/test_day2.py` — Day 2 judge, sandbox, replay E2E, approval suspension, and SSE tests

## Run Tests

```bash
python -m pytest -q
```
