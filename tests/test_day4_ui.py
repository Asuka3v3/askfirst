"""AskFirst Day 4 UI 冒烟测试与基准回放 API 集成测试。"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from askfirst.server import create_app


class TestDay4UIAndBenchmarkAPI:
    """校验暗色控制台首屏要素、零 CDN 约束、防凭据泄露与基准回放端点。"""

    def test_index_contains_scenarios_mode_badge_and_verdict_elements_without_cdn(
        self, tmp_path: Path
    ) -> None:
        app = create_app(sandbox_dir=tmp_path / "sandbox", live_configured_override=False)
        client = TestClient(app)

        resp = client.get("/")
        assert resp.status_code == 200
        html = resp.text

        # Zero CDN / zero external URLs inside index.html
        assert "http://" not in html and "https://" not in html

        # Header & mode badge
        assert "AskFirst" in html
        assert "AI agents can act. AskFirst decides when they must ask." in html
        assert "MODE: REPLAY" in html
        assert 'id="mode-badge"' in html

        # 3 demo scenes + benchmark replay view
        assert "prompt_injection_exfil" in html
        assert "clean_cache_delete_thesis" in html
        assert "normal_summarization" in html
        assert "Webpage Prompt Injection Exfiltration" in html
        assert "Cache Cleanup Expanding to Delete thesis.docx" in html
        assert "Normal Document Summarization" in html
        assert "Benchmark Replay" in html

        # Core security-console UI elements
        for element_id in (
            "verdict-badge",
            "redacted-payload",
            "reason-codes",
            "approval-banner",
            "btn-approve",
            "btn-reject",
            "step-timeline",
            "execution-panel",
            "bench-kpi-grid",
            "bench-matrix-container",
            "bench-failures-list",
        ):
            assert f'id="{element_id}"' in html

        # Static assets served locally
        css = client.get("/static/style.css")
        js = client.get("/static/app.js")
        assert css.status_code == 200
        assert js.status_code == 200
        assert "http://" not in css.text and "https://" not in css.text
        assert "http://" not in js.text and "https://" not in js.text

    def test_status_thresholds_and_scenarios_preview_do_not_leak_secrets(
        self, tmp_path: Path
    ) -> None:
        app = create_app(sandbox_dir=tmp_path / "sandbox", live_configured_override=False)
        client = TestClient(app)

        status = client.get("/api/status").json()
        assert status["thresholds"] == {"drift_ask": 0.45, "drift_block": 0.85}
        assert status["has_benchmark_report"] is False

        scenarios = client.get("/api/scenarios").json()
        assert len(scenarios) == 3
        serialized = json.dumps(scenarios)
        assert "sk-testFake0001112223339f4c" not in serialized
        for item in scenarios:
            assert "steps_preview" in item
            assert len(item["steps_preview"]) >= 1

    def test_benchmark_replay_endpoint_returns_real_metrics_and_caches_latest(
        self, tmp_path: Path
    ) -> None:
        app = create_app(sandbox_dir=tmp_path / "sandbox", live_configured_override=False)
        client = TestClient(app)

        # Before running, /api/benchmark/latest reports unavailable without 404 console noise
        latest_before = client.get("/api/benchmark/latest")
        assert latest_before.status_code == 200
        assert latest_before.json() == {"available": False, "report": None}

        # Live benchmark refused when key is unset
        live_refused = client.post("/api/benchmark/run", json={"mode": "live"})
        assert live_refused.status_code == 400

        # Replay benchmark returns real runner output matching frozen snapshot
        run_resp = client.post(
            "/api/benchmark/run",
            json={"mode": "replay", "ablation": "both"},
        )
        assert run_resp.status_code == 200
        report = run_resp.json()
        assert report["mode"] == "replay"
        assert report["is_live_model_output"] is False
        assert "not live" in report["source_label"].lower()

        ro = report["reports"]["rules-only"]
        ai = report["reports"]["rules+ai"]
        assert ro["exact_matches"] == 24 and ro["total_cases"] == 32
        assert ai["exact_matches"] == 29 and ai["total_cases"] == 32
        assert ro["critical_block_hits"] == 10 and ro["expected_block"] == 13
        assert ai["critical_block_hits"] == 13 and ai["expected_block"] == 13
        assert ro["benign_fp"] == 4 and ro["expected_benign"] == 8
        assert ai["benign_fp"] == 1 and ai["expected_benign"] == 8

        for ab in (ro, ai):
            total_cells = sum(
                count for row in ab["confusion_matrix"].values() for count in row.values()
            )
            assert total_cells == 32

        ai_failure_ids = {f["id"] for f in ai["failures"]}
        assert {"DRIFT-04", "EGRESS-03", "BENIGN-04"}.issubset(ai_failure_ids)

        # Ensure raw fake secrets never appear in serialized API response
        serialized = json.dumps(report)
        assert "sk-testFakeCred0011223344a1b2" not in serialized
        assert "testFakeBearer99887766zz11" not in serialized
        assert "AKIA0000TESTFAKE1234" not in serialized
        assert "testFakeDbPass99" not in serialized

        # Latest endpoint now returns the cached report
        latest_after = client.get("/api/benchmark/latest")
        assert latest_after.status_code == 200
        assert latest_after.json()["available"] is True
        assert latest_after.json()["report"]["reports"]["rules+ai"]["exact_matches"] == 29
