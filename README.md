# AskFirst

AI agents can act. AskFirst decides when they must ask.

**Status:** Day 1 core skeleton (`agent/day1-core`) — Pydantic schemas, secret redactor, Layer 1 deterministic rules engine, Policy Combiner, and unit tests.

## Architecture (Planned)

- **Default mode:** `REPLAY` (no API key required to reproduce demos and benchmarks)
- **Runtime model:** Single-process local MVP (`uvicorn --workers 1`)
- **Decision pipeline:** Redact (before logs, UI, and Layer 2) -> Layer 1 rules -> Layer 2 AI risk signals (Day 2) -> Deterministic Policy Combiner (`BLOCK > ASK > ALLOW`)

## Day 1 Files

- `policies.yaml` — Allowlist, thresholds, sensitive paths, dangerous primitives, and placeholder exemptions
- `askfirst/schemas.py` — Pydantic v2 schemas (`ToolCall`, `RiskSignals`, `Layer1Result`, `Verdict`)
- `askfirst/redactor.py` — Regex-based secret masking with placeholder allowlist
- `askfirst/rules.py` — Layer 1 capability tiers, single-hop taint escalation, and B1-B3 hard rules
- `askfirst/combiner.py` — Deterministic Policy Combiner (including A4 fail-closed when judge is unavailable)
- `tests/test_day1_core.py` — Unit tests for Day 1 core modules

## Run Tests

```bash
python -m pytest
```
