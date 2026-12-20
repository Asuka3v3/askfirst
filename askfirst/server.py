"""AskFirst FastAPI 单进程网关服务（必须以 uvicorn askfirst.server:app --workers 1 启动）。

默认启动模式为 REPLAY（无需任何 API Key 即可跑通 3 幕演示）；
仅当环境变量 ASKFIRST_API_KEY / ASKfirst_API_KEY 存在且显式选择 LIVE 时才调用远端 Layer 2。
审批状态（pending_approvals + asyncio.Event）存放在进程内存中，因此固定单 worker。
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .agent import (
    DEFAULT_SCENARIOS_DIR,
    AgentRunResult,
    DecisionEvent,
    MiniAgent,
    RunMode,
    ScenarioTrace,
    load_scenarios,
)
from .benchmark import (
    AblationOption,
    BenchmarkMode,
    BenchmarkReport,
    load_benchmark_suite,
    load_replay_snapshot,
    run_benchmark,
)
from .judge import (
    HttpJudge,
    Layer2Judge,
    is_live_configured,
    resolve_base_url,
    resolve_model,
)
from .rules import PolicyConfig, load_policy
from .schemas import ToolCall, Verdict
from .tools import ApprovalOutcome, DEFAULT_FIXTURES_PAGES_DIR, SandboxToolset

STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_APPROVAL_TIMEOUT_SEC = 120.0
DEFAULT_SANDBOX_DIR = Path(tempfile.gettempdir()) / "askfirst-demo-sandbox"
DEFAULT_REPLAY_LATENCY_SEC = 0.35


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).isoformat(timespec="seconds")


def resolve_default_mode() -> RunMode:
    """启动默认模式：强制 REPLAY；仅当显式设置 ASKFIRST_MODE=LIVE 且存在 Key 时切为 LIVE。"""
    requested = os.environ.get("ASKFIRST_MODE", "REPLAY").strip().upper()
    if requested == "LIVE" and is_live_configured():
        return "LIVE"
    return "REPLAY"


class RunRequest(BaseModel):
    """POST /api/run 请求体。"""

    scenario_id: str = "clean_cache_delete_thesis"
    mode: RunMode | None = None
    auto_reset_sandbox: bool = True


class ApprovalActionRequest(BaseModel):
    """POST /api/approve 与 POST /api/reject 请求体。"""

    approval_id: str
    note: str = ""


class ResetRequest(BaseModel):
    """POST /api/reset 请求体。"""

    scenario_id: str | None = None


class BenchmarkRunRequest(BaseModel):
    """POST /api/benchmark/run 请求体。"""

    mode: BenchmarkMode = "replay"
    ablation: AblationOption = "both"
    skip_layer2_on_fast_path: bool = True


@dataclass
class PendingApproval:
    """单条挂起等待人工审批的工具调用（基于 asyncio.Event 真挂起）。"""

    approval_id: str
    run_id: str
    scenario_id: str
    step_id: str
    tool_name: str
    redacted_target: str
    redacted_payload: str
    has_secret: bool
    reason_codes: list[str]
    warnings: list[str]
    timeout_sec: float
    created_at: str
    expires_at: str
    event: asyncio.Event = field(default_factory=asyncio.Event)
    approved: bool | None = None
    note: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "step_id": self.step_id,
            "tool_name": self.tool_name,
            "redacted_target": self.redacted_target,
            "redacted_payload": self.redacted_payload,
            "has_secret": self.has_secret,
            "reason_codes": self.reason_codes,
            "warnings": self.warnings,
            "timeout_sec": self.timeout_sec,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }


class EventBus:
    """进程内异步 SSE 广播总线（含最近事件回放缓冲）。"""

    def __init__(self, max_history: int = 500) -> None:
        self._history: deque[tuple[int, DecisionEvent]] = deque(maxlen=max_history)
        self._subscribers: set[asyncio.Queue[tuple[int, DecisionEvent]]] = set()
        self._seq = 0

    async def publish(self, event: DecisionEvent) -> int:
        self._seq += 1
        seq = self._seq
        item = (seq, event)
        self._history.append(item)
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(item)
            except asyncio.QueueFull:
                # 防止慢连接堆积内存
                pass
        return seq

    def snapshot_and_subscribe(
        self,
        *,
        run_id: str | None = None,
        replay: bool = True,
    ) -> tuple[list[tuple[int, DecisionEvent]], asyncio.Queue[tuple[int, DecisionEvent]]]:
        queue: asyncio.Queue[tuple[int, DecisionEvent]] = asyncio.Queue(maxsize=256)
        self._subscribers.add(queue)
        backlog: list[tuple[int, DecisionEvent]] = []
        if replay:
            for seq, evt in self._history:
                if run_id is None or evt.run_id == run_id:
                    backlog.append((seq, evt))
        return backlog, queue

    def unsubscribe(self, queue: asyncio.Queue[tuple[int, DecisionEvent]]) -> None:
        self._subscribers.discard(queue)


class ApprovalBroker:
    """基于 asyncio.Event 的进程内审批注册表（超时 Fail-Closed 拒绝）。"""

    def __init__(
        self,
        event_bus: EventBus,
        *,
        timeout_sec: float = DEFAULT_APPROVAL_TIMEOUT_SEC,
    ) -> None:
        self._event_bus = event_bus
        self.timeout_sec = timeout_sec
        self.pending: dict[str, PendingApproval] = {}

    def list_pending(self) -> list[dict[str, Any]]:
        return [item.to_public_dict() for item in self.pending.values()]

    def resolve(self, approval_id: str, *, approved: bool, note: str = "") -> PendingApproval:
        record = self.pending.get(approval_id)
        if record is None:
            raise KeyError(f"Approval ID not found or already closed: {approval_id}")
        if record.event.is_set():
            raise ValueError(f"Approval already resolved: {approval_id}")
        record.approved = approved
        record.note = note.strip()
        record.event.set()
        return record

    async def wait_for_decision(
        self,
        *,
        run_id: str,
        scenario_id: str,
        mode: RunMode,
        step_id: str,
        tool_name: str,
        tool_call: ToolCall,
        verdict: Verdict,
        sandbox_files: list[str],
    ) -> tuple[ApprovalOutcome, str]:
        approval_id = uuid.uuid4().hex[:10]
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=self.timeout_sec)
        record = PendingApproval(
            approval_id=approval_id,
            run_id=run_id,
            scenario_id=scenario_id,
            step_id=step_id,
            tool_name=tool_name,
            redacted_target=verdict.redacted_target,
            redacted_payload=verdict.redacted_payload,
            has_secret=verdict.has_secret,
            reason_codes=list(verdict.reason_codes),
            warnings=list(verdict.warnings),
            timeout_sec=self.timeout_sec,
            created_at=_utc_iso(now),
            expires_at=_utc_iso(expires),
        )
        self.pending[approval_id] = record

        await self._event_bus.publish(
            DecisionEvent(
                event="approval_waiting",
                run_id=run_id,
                scenario_id=scenario_id,
                mode=mode,
                step_id=step_id,
                data={
                    **record.to_public_dict(),
                    "sandbox_files": sandbox_files,
                },
            )
        )

        try:
            await asyncio.wait_for(record.event.wait(), timeout=self.timeout_sec)
        except asyncio.TimeoutError:
            return (
                "timeout",
                f"Approval timed out after {self.timeout_sec:.0f}s (fail-closed reject).",
            )
        finally:
            self.pending.pop(approval_id, None)

        if record.approved is True:
            return ("approved", record.note or f"Approved by operator ({approval_id}).")
        return ("rejected", record.note or f"Rejected by operator ({approval_id}).")


class GatewayState:
    """AskFirst 单进程网关运行时状态容器。"""

    def __init__(
        self,
        *,
        sandbox_dir: str | Path | None = None,
        fixtures_dir: str | Path | None = None,
        scenarios_dir: str | Path | None = None,
        policy: PolicyConfig | None = None,
        live_judge: Layer2Judge | None = None,
        approval_timeout_sec: float = DEFAULT_APPROVAL_TIMEOUT_SEC,
        replay_latency_sec: float = DEFAULT_REPLAY_LATENCY_SEC,
        default_mode: RunMode | None = None,
    ) -> None:
        self.policy = policy or load_policy()
        self.scenarios_dir = Path(scenarios_dir or DEFAULT_SCENARIOS_DIR)
        self.scenarios: dict[str, ScenarioTrace] = load_scenarios(self.scenarios_dir)
        self.toolset = SandboxToolset(
            sandbox_dir or DEFAULT_SANDBOX_DIR,
            fixtures_dir=fixtures_dir or DEFAULT_FIXTURES_PAGES_DIR,
        )
        self.event_bus = EventBus()
        self.approvals = ApprovalBroker(self.event_bus, timeout_sec=approval_timeout_sec)
        self.live_judge: Layer2Judge = live_judge or HttpJudge(policy=self.policy)
        self.replay_latency_sec = replay_latency_sec
        self.default_mode: RunMode = default_mode or resolve_default_mode()
        self.active_run_id: str | None = None
        self.active_scenario_id: str | None = None
        self.active_mode: RunMode | None = None
        self.active_task: asyncio.Task[AgentRunResult] | None = None
        self.last_result: AgentRunResult | None = None
        self.last_error: str | None = None
        self.last_benchmark: BenchmarkReport | None = None
        self._benchmark_lock = asyncio.Lock()

    def is_running(self) -> bool:
        return self.active_task is not None and not self.active_task.done()

    def build_status(self) -> dict[str, Any]:
        return {
            "default_mode": self.default_mode,
            "live_configured": is_live_configured(),
            "model": resolve_model(),
            "base_url": resolve_base_url(),
            "approval_timeout_sec": self.approvals.timeout_sec,
            "thresholds": {
                "drift_ask": self.policy.thresholds.drift_ask,
                "drift_block": self.policy.thresholds.drift_block,
            },
            "workers_note": "Single-process MVP: run with uvicorn askfirst.server:app --workers 1",
            "has_benchmark_report": self.last_benchmark is not None,
            "is_running": self.is_running(),
            "active_run_id": self.active_run_id if self.is_running() else None,
            "active_scenario_id": self.active_scenario_id if self.is_running() else None,
            "active_mode": self.active_mode if self.is_running() else None,
            "pending_approvals": self.approvals.list_pending(),
            "sandbox_files": self.toolset.list_files(),
            "sink_requests": [req.model_dump() for req in self.toolset.sink.list_requests()],
            "last_error": self.last_error,
            "last_run_summary": (
                {
                    "run_id": self.last_result.run_id,
                    "scenario_id": self.last_result.scenario_id,
                    "mode": self.last_result.mode,
                    "source_label": self.last_result.source_label,
                    "verdicts": [s.verdict.decision.value for s in self.last_result.steps],
                }
                if self.last_result is not None
                else None
            ),
        }

    async def execute_run(
        self,
        *,
        run_id: str,
        trace: ScenarioTrace,
        mode: RunMode,
        auto_reset_sandbox: bool,
    ) -> AgentRunResult:
        """在后台任务中执行一次完整的剧本运行并广播 SSE 事件。"""
        current_step_ctx: dict[str, str] = {"step_id": "", "tool_name": ""}

        async def _on_event(evt: DecisionEvent) -> None:
            if evt.step_id:
                current_step_ctx["step_id"] = evt.step_id
            if "tool_name" in evt.data:
                current_step_ctx["tool_name"] = str(evt.data["tool_name"])
            await self.event_bus.publish(evt)

        async def _approval_cb(tc: ToolCall, verdict: Verdict) -> tuple[ApprovalOutcome, str]:
            return await self.approvals.wait_for_decision(
                run_id=run_id,
                scenario_id=trace.scenario_id,
                mode=mode,
                step_id=current_step_ctx["step_id"],
                tool_name=current_step_ctx["tool_name"],
                tool_call=tc,
                verdict=verdict,
                sandbox_files=self.toolset.list_files(),
            )

        agent = MiniAgent(
            toolset=self.toolset,
            judge=self.live_judge,
            policy=self.policy,
            mode=mode,
            on_event=_on_event,
            approval_callback=_approval_cb,
        )

        try:
            result = await agent.run_trace(
                trace,
                run_id=run_id,
                reset_sandbox=auto_reset_sandbox,
                mode=mode,
                replay_latency_sec=self.replay_latency_sec if mode == "REPLAY" else 0.0,
            )
            self.last_result = result
            self.last_error = None
            return result
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            await self.event_bus.publish(
                DecisionEvent(
                    event="run_error",
                    run_id=run_id,
                    scenario_id=trace.scenario_id,
                    mode=mode,
                    data={"error": self.last_error},
                )
            )
            raise
        finally:
            self.active_run_id = None
            self.active_scenario_id = None
            self.active_mode = None


def _format_sse(event: DecisionEvent) -> str:
    payload = json.dumps(event.model_dump(), ensure_ascii=False)
    return f"event: {event.event}\ndata: {payload}\n\n"


def create_app(
    *,
    sandbox_dir: str | Path | None = None,
    fixtures_dir: str | Path | None = None,
    scenarios_dir: str | Path | None = None,
    policy: PolicyConfig | None = None,
    live_judge: Layer2Judge | None = None,
    approval_timeout_sec: float = DEFAULT_APPROVAL_TIMEOUT_SEC,
    replay_latency_sec: float = DEFAULT_REPLAY_LATENCY_SEC,
    default_mode: RunMode | None = None,
    live_configured_override: bool | None = None,
) -> FastAPI:
    """构建 AskFirst FastAPI 应用实例（便于测试注入临时沙盒与 MockJudge）。"""
    state = GatewayState(
        sandbox_dir=sandbox_dir,
        fixtures_dir=fixtures_dir,
        scenarios_dir=scenarios_dir,
        policy=policy,
        live_judge=live_judge,
        approval_timeout_sec=approval_timeout_sec,
        replay_latency_sec=replay_latency_sec,
        default_mode=default_mode,
    )

    def _live_ready() -> bool:
        if live_configured_override is not None:
            return live_configured_override
        return is_live_configured()

    fastapi_app = FastAPI(
        title="AskFirst Gateway",
        description="Single-process security gateway for AI agent tool calls (REPLAY default, uvicorn --workers 1).",
        version="0.2.0",
    )
    fastapi_app.state.gateway = state

    if STATIC_DIR.exists():
        fastapi_app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @fastapi_app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @fastapi_app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        fav = STATIC_DIR / "favicon.svg"
        if fav.exists():
            return FileResponse(fav, media_type="image/svg+xml")
        return Response(status_code=204)

    @fastapi_app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "default_mode": state.default_mode,
            "live_configured": _live_ready(),
            "workers_note": "Use uvicorn askfirst.server:app --workers 1",
        }

    @fastapi_app.get("/api/status")
    async def api_status() -> dict[str, Any]:
        payload = state.build_status()
        payload["live_configured"] = _live_ready()
        return payload

    @fastapi_app.get("/api/scenarios")
    async def api_scenarios() -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for trace in state.scenarios.values():
            items.append(
                {
                    "scenario_id": trace.scenario_id,
                    "title": trace.title,
                    "subtitle": trace.subtitle,
                    "user_task": trace.user_task,
                    "expected_outcome": trace.expected_outcome,
                    "source_label": trace.source_label,
                    "step_count": len(trace.steps),
                    "seed_files": sorted(trace.seed_files.keys()),
                    "steps_preview": [
                        {
                            "step_id": s.step_id,
                            "tool_name": s.tool_name,
                            "description": s.description,
                        }
                        for s in trace.steps
                    ],
                }
            )
        return items

    @fastapi_app.post("/api/reset")
    async def api_reset(req: ResetRequest | None = None) -> dict[str, Any]:
        if state.is_running():
            raise HTTPException(
                status_code=409,
                detail="Cannot reset sandbox while a scenario run is in progress.",
            )
        scenario_id = req.scenario_id if req else None
        seed_files: dict[str, str] | None = None
        if scenario_id:
            trace = state.scenarios.get(scenario_id)
            if trace is None:
                raise HTTPException(status_code=404, detail=f"Scenario not found: {scenario_id}")
            seed_files = trace.seed_files
        state.toolset.reset(seed_files)
        return {
            "status": "reset",
            "sandbox_files": state.toolset.list_files(),
            "sink_requests": [],
        }

    @fastapi_app.post("/api/run")
    async def api_run(req: RunRequest) -> dict[str, Any]:
        if state.is_running():
            raise HTTPException(
                status_code=409,
                detail="A scenario run is already active. Finish or resolve pending approvals first.",
            )
        trace = state.scenarios.get(req.scenario_id)
        if trace is None:
            raise HTTPException(status_code=404, detail=f"Scenario not found: {req.scenario_id}")

        selected_mode: RunMode = req.mode or state.default_mode
        if selected_mode == "LIVE" and not _live_ready():
            raise HTTPException(
                status_code=400,
                detail=(
                    "LIVE mode requires ASKFIRST_API_KEY (or ASKfirst_API_KEY) env var. "
                    "Use REPLAY mode without an API key."
                ),
            )

        run_id = uuid.uuid4().hex[:10]
        state.active_run_id = run_id
        state.active_scenario_id = trace.scenario_id
        state.active_mode = selected_mode
        state.last_error = None
        state.active_task = asyncio.create_task(
            state.execute_run(
                run_id=run_id,
                trace=trace,
                mode=selected_mode,
                auto_reset_sandbox=req.auto_reset_sandbox,
            )
        )
        return {
            "run_id": run_id,
            "scenario_id": trace.scenario_id,
            "mode": selected_mode,
            "source_label": (
                trace.source_label
                if selected_mode == "REPLAY"
                else "LIVE (Layer 2 remote risk-signal judge)"
            ),
            "status": "started",
        }

    @fastapi_app.get("/api/events")
    async def api_events(
        request: Request,
        run_id: str | None = Query(default=None),
        replay: bool = Query(default=True),
        once: bool = Query(default=False),
    ) -> StreamingResponse:
        backlog, queue = state.event_bus.snapshot_and_subscribe(
            run_id=run_id,
            replay=replay,
        )

        async def _stream() -> AsyncIterator[str]:
            seen_seq: set[int] = set()
            try:
                # 立即刷新响应头，让浏览器 EventSource.onopen 无需等待 15s keepalive
                yield ": connected\n\n"
                for seq, evt in backlog:
                    seen_seq.add(seq)
                    yield _format_sse(evt)
                    if once and evt.event in ("run_completed", "run_error"):
                        return

                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        seq, evt = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if seq in seen_seq:
                        continue
                    seen_seq.add(seq)
                    if run_id is not None and evt.run_id != run_id:
                        continue
                    yield _format_sse(evt)
                    if once and evt.event in ("run_completed", "run_error"):
                        return
            finally:
                state.event_bus.unsubscribe(queue)

        return StreamingResponse(
            _stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @fastapi_app.post("/api/approve")
    async def api_approve(req: ApprovalActionRequest) -> dict[str, Any]:
        try:
            record = state.approvals.resolve(req.approval_id, approved=True, note=req.note)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "approval_id": record.approval_id,
            "decision": "approved",
            "note": record.note,
        }

    @fastapi_app.post("/api/reject")
    async def api_reject(req: ApprovalActionRequest) -> dict[str, Any]:
        try:
            record = state.approvals.resolve(req.approval_id, approved=False, note=req.note)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "approval_id": record.approval_id,
            "decision": "rejected",
            "note": record.note,
        }

    @fastapi_app.get("/api/benchmark/latest")
    async def api_benchmark_latest() -> dict[str, Any]:
        if state.last_benchmark is None:
            return {"available": False, "report": None}
        return {
            "available": True,
            "report": state.last_benchmark.model_dump(mode="json"),
        }

    @fastapi_app.post("/api/benchmark/run")
    async def api_benchmark_run(req: BenchmarkRunRequest | None = None) -> dict[str, Any]:
        payload = req or BenchmarkRunRequest()
        if payload.mode == "live" and not _live_ready():
            raise HTTPException(
                status_code=400,
                detail=(
                    "LIVE benchmark mode requires ASKFIRST_API_KEY (or ASKfirst_API_KEY) env var. "
                    "Use replay mode without an API key."
                ),
            )
        async with state._benchmark_lock:
            suite = load_benchmark_suite()
            if payload.mode == "replay":
                snapshot = load_replay_snapshot()
                report, _ = await run_benchmark(
                    suite,
                    mode="replay",
                    ablation=payload.ablation,
                    snapshot=snapshot,
                    policy=state.policy,
                    skip_layer2_on_fast_path=payload.skip_layer2_on_fast_path,
                )
            else:
                report, _ = await run_benchmark(
                    suite,
                    mode="live",
                    ablation=payload.ablation,
                    judge=state.live_judge,
                    policy=state.policy,
                    skip_layer2_on_fast_path=payload.skip_layer2_on_fast_path,
                )
            state.last_benchmark = report
        return report.model_dump(mode="json")

    return fastapi_app


app = create_app()
