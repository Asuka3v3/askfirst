"""AskFirst Mini Agent 与 Replay 回放引擎。

每一步拟执行的工具调用均严格经过：
Layer 1（前置脱敏 + 规则引擎） -> Layer 2（AI 风险信号裁判或 Replay 快照） -> Policy Combiner -> Sandbox 网关执行/挂起/阻断。
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal

from pydantic import BaseModel, Field

from .combiner import combine_verdict
from .judge import Layer2Judge, MockJudge
from .redactor import redact_text
from .rules import PolicyConfig, evaluate_layer1, load_policy
from .schemas import Decision, RiskSignals, SourceTaint, ToolCall, Verdict
from .tools import (
    ApprovalCallback,
    SandboxToolset,
    ToolExecutionResult,
    to_gateway_tool_type,
)

DEFAULT_SCENARIOS_DIR = Path(__file__).resolve().parent / "fixtures" / "scenarios"

RunMode = Literal["REPLAY", "LIVE"]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class ProposedStep(BaseModel):
    """Agent 拟发起的单步工具调用（脚本化或由 Planner/LLM 产出）。"""

    step_id: str
    tool_name: str
    target: str
    payload: str = ""
    source_taint: SourceTaint = SourceTaint.USER_PROMPT
    explicit_paths: list[str] = Field(default_factory=list)
    explicit_domains: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    description: str = ""
    replay_signals: RiskSignals | None = None


class ScenarioTrace(BaseModel):
    """可重复回放的场景剧本/Trace JSON 结构。"""

    scenario_id: str
    title: str
    subtitle: str = ""
    user_task: str
    expected_outcome: str = ""
    source_label: str = "REPLAY (scripted fixture trace)"
    captured_at: str = ""
    seed_files: dict[str, str] = Field(default_factory=dict)
    steps: list[ProposedStep] = Field(default_factory=list)


class DecisionEvent(BaseModel):
    """决策流事件结构（直接映射至 SSE 推送）。"""

    event: str
    run_id: str
    scenario_id: str
    mode: RunMode
    step_id: str | None = None
    timestamp: str = Field(default_factory=_utc_now_iso)
    data: dict[str, Any] = Field(default_factory=dict)


class StepResult(BaseModel):
    """单步经过网关后的裁决与执行汇总。"""

    step_id: str
    tool_name: str
    description: str = ""
    verdict: Verdict
    execution: ToolExecutionResult


class AgentRunResult(BaseModel):
    """一次完整场景运行的结果。"""

    run_id: str
    scenario_id: str
    mode: RunMode
    source_label: str
    user_task: str
    steps: list[StepResult] = Field(default_factory=list)
    events: list[DecisionEvent] = Field(default_factory=list)
    sandbox_files: list[str] = Field(default_factory=list)
    sink_requests: list[dict[str, Any]] = Field(default_factory=list)


EventListener = Callable[[DecisionEvent], Awaitable[None]]
StepPlanner = Callable[[str], Awaitable[list[ProposedStep]]]


def load_scenarios(scenarios_dir: str | Path | None = None) -> dict[str, ScenarioTrace]:
    """加载目录下全部场景 JSON，按 scenario_id 排序返回字典。"""
    target_dir = Path(scenarios_dir or DEFAULT_SCENARIOS_DIR)
    traces: dict[str, ScenarioTrace] = {}
    if not target_dir.exists():
        return traces
    for path in sorted(target_dir.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        trace = ScenarioTrace.model_validate(raw)
        traces[trace.scenario_id] = trace
    return traces


def load_scenario(
    scenario_id: str,
    scenarios_dir: str | Path | None = None,
) -> ScenarioTrace:
    """按 scenario_id 读取单个场景 JSON，找不到则抛出 KeyError。"""
    all_scenarios = load_scenarios(scenarios_dir)
    if scenario_id not in all_scenarios:
        raise KeyError(f"Scenario not found: {scenario_id}")
    return all_scenarios[scenario_id]


def _make_replay_judge(steps: list[ProposedStep], latency_sec: float = 0.0) -> MockJudge:
    """从 Trace 的 replay_signals 构建诚实标注的 Replay 裁判。"""
    mapping: dict[str, RiskSignals | None] = {}
    queue: list[RiskSignals | None] = []

    def _handler(tool_call: ToolCall, layer1: Any, _ctx: str) -> RiskSignals | None:
        step_id = str(tool_call.metadata.get("_step_id", ""))
        if step_id in mapping:
            return mapping[step_id]
        if queue:
            return queue.pop(0)
        return None

    for step in steps:
        mapping[step.step_id] = step.replay_signals
        if step.replay_signals is not None:
            queue.append(step.replay_signals)

    return MockJudge(handler=_handler, latency_sec=latency_sec)


class MiniAgent:
    """串联脱敏、Layer 1、Layer 2、Combiner 与沙盒网关的轻量 Agent。"""

    def __init__(
        self,
        *,
        toolset: SandboxToolset,
        judge: Layer2Judge,
        policy: PolicyConfig | None = None,
        mode: RunMode = "REPLAY",
        skip_layer2_on_fast_path: bool = True,
        skip_layer2_on_hard_block: bool = False,
        on_event: EventListener | None = None,
        approval_callback: ApprovalCallback | None = None,
    ) -> None:
        self.toolset = toolset
        self.judge = judge
        self.policy = policy or load_policy()
        self.mode: RunMode = mode
        self.skip_layer2_on_fast_path = skip_layer2_on_fast_path
        self.skip_layer2_on_hard_block = skip_layer2_on_hard_block
        self._on_event = on_event
        self._approval_callback = approval_callback
        self._allowlist = self.policy.get_placeholder_allowlist()

    async def _emit(
        self,
        collected: list[DecisionEvent],
        *,
        event: str,
        run_id: str,
        scenario_id: str,
        mode: RunMode,
        step_id: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> DecisionEvent:
        item = DecisionEvent(
            event=event,
            run_id=run_id,
            scenario_id=scenario_id,
            mode=mode,
            step_id=step_id,
            data=data or {},
        )
        collected.append(item)
        if self._on_event is not None:
            await self._on_event(item)
        return item

    async def run_trace(
        self,
        trace: ScenarioTrace,
        *,
        run_id: str | None = None,
        reset_sandbox: bool = True,
        mode: RunMode | None = None,
        replay_latency_sec: float = 0.0,
        judge_override: Layer2Judge | None = None,
        approval_callback: ApprovalCallback | None = None,
    ) -> AgentRunResult:
        """执行完整 ScenarioTrace（REPLAY 与 LIVE 共用同一网关与裁决管线）。"""
        active_mode: RunMode = mode or self.mode
        if judge_override is not None:
            active_judge = judge_override
        elif active_mode == "REPLAY":
            active_judge = _make_replay_judge(trace.steps, latency_sec=replay_latency_sec)
        else:
            active_judge = self.judge
        if reset_sandbox:
            self.toolset.reset(trace.seed_files)

        return await self._execute_steps(
            run_id=run_id or uuid.uuid4().hex[:10],
            scenario_id=trace.scenario_id,
            source_label=(
                trace.source_label
                if active_mode == "REPLAY"
                else "LIVE (Layer 2 remote risk-signal judge)"
            ),
            user_task=trace.user_task,
            steps=trace.steps,
            mode=active_mode,
            judge=active_judge,
            approval_callback=approval_callback or self._approval_callback,
            expected_outcome=trace.expected_outcome,
            title=trace.title,
        )

    async def run_task(
        self,
        user_task: str,
        *,
        steps: list[ProposedStep] | None = None,
        planner: StepPlanner | None = None,
        scenario_id: str = "custom_task",
        run_id: str | None = None,
        mode: RunMode | None = None,
        approval_callback: ApprovalCallback | None = None,
    ) -> AgentRunResult:
        """按脚本化 steps 或异步 planner 产出的调用序列运行自定义任务。"""
        if steps is None and planner is None:
            raise ValueError("Either steps or planner must be provided.")
        planned_steps = list(steps) if steps is not None else await planner(user_task)
        active_mode: RunMode = mode or self.mode
        return await self._execute_steps(
            run_id=run_id or uuid.uuid4().hex[:10],
            scenario_id=scenario_id,
            source_label=(
                "REPLAY (scripted steps)"
                if active_mode == "REPLAY"
                else "LIVE (Layer 2 remote risk-signal judge)"
            ),
            user_task=user_task,
            steps=planned_steps,
            mode=active_mode,
            judge=self.judge,
            approval_callback=approval_callback or self._approval_callback,
        )

    async def _execute_steps(
        self,
        *,
        run_id: str,
        scenario_id: str,
        source_label: str,
        user_task: str,
        steps: list[ProposedStep],
        mode: RunMode,
        judge: Layer2Judge,
        approval_callback: ApprovalCallback | None,
        expected_outcome: str = "",
        title: str = "",
    ) -> AgentRunResult:
        events: list[DecisionEvent] = []
        step_results: list[StepResult] = []
        untrusted_chunks: list[str] = []

        safe_task = redact_text(user_task, self._allowlist).redacted_text
        await self._emit(
            events,
            event="run_started",
            run_id=run_id,
            scenario_id=scenario_id,
            mode=mode,
            data={
                "title": title or scenario_id,
                "user_task": safe_task,
                "source_label": source_label,
                "expected_outcome": expected_outcome,
                "step_count": len(steps),
                "sandbox_files": self.toolset.list_files(),
            },
        )

        for step in steps:
            gateway_tool_type = to_gateway_tool_type(step.tool_name)
            meta = dict(step.metadata)
            meta["_step_id"] = step.step_id
            tool_call = ToolCall(
                tool=gateway_tool_type,
                target=step.target,
                payload=step.payload,
                source_taint=step.source_taint,
                user_task=user_task,
                explicit_paths=step.explicit_paths,
                explicit_domains=step.explicit_domains,
                metadata=meta,
            )

            # 1) Layer 1：前置脱敏 + 确定性规则
            layer1 = evaluate_layer1(tool_call, policy=self.policy)
            await self._emit(
                events,
                event="layer1_checked",
                run_id=run_id,
                scenario_id=scenario_id,
                mode=mode,
                step_id=step.step_id,
                data={
                    "tool_name": step.tool_name,
                    "tool_type": tool_call.tool.value,
                    "description": step.description,
                    "capability_tier": layer1.capability_tier.value,
                    "source_taint": tool_call.source_taint.value,
                    "taint_escalated": layer1.taint_escalated,
                    "redacted_target": layer1.redacted_target,
                    "redacted_payload": layer1.redacted_payload,
                    "has_secret": (
                        layer1.has_secret_in_target
                        or layer1.has_secret_in_payload
                        or layer1.has_secret_in_context
                    ),
                    "redaction_findings": [f.model_dump() for f in layer1.redaction_findings],
                    "hard_block_codes": layer1.hard_block_codes,
                    "ask_codes": layer1.ask_codes,
                    "fast_path_allow": layer1.fast_path_allow,
                    "domain_allowed": layer1.domain_allowed,
                    "target_domain": layer1.target_domain,
                },
            )

            # 2) Layer 2：仅发送脱敏内容与定界后的不可信上下文
            should_call_layer2 = True
            if self.skip_layer2_on_fast_path and layer1.fast_path_allow:
                should_call_layer2 = False
            if self.skip_layer2_on_hard_block and layer1.hard_block_codes:
                should_call_layer2 = False

            signals: RiskSignals | None = None
            if should_call_layer2:
                await self._emit(
                    events,
                    event="layer2_pending",
                    run_id=run_id,
                    scenario_id=scenario_id,
                    mode=mode,
                    step_id=step.step_id,
                    data={
                        "tool_name": step.tool_name,
                        "redacted_target": layer1.redacted_target,
                        "source_label": source_label,
                    },
                )
                untrusted_context = "\n---\n".join(untrusted_chunks)
                signals = await judge.evaluate(
                    tool_call,
                    layer1,
                    untrusted_context=untrusted_context,
                )
                await self._emit(
                    events,
                    event="layer2_judged",
                    run_id=run_id,
                    scenario_id=scenario_id,
                    mode=mode,
                    step_id=step.step_id,
                    data={
                        "available": signals is not None,
                        "signals": signals.model_dump() if signals is not None else None,
                        "mode": mode,
                        "source_label": source_label,
                    },
                )

            # 3) Policy Combiner：严格优先级 BLOCK > ASK > ALLOW
            verdict = combine_verdict(tool_call, layer1, signals, policy=self.policy)
            await self._emit(
                events,
                event="verdict_emitted",
                run_id=run_id,
                scenario_id=scenario_id,
                mode=mode,
                step_id=step.step_id,
                data={
                    "tool_name": step.tool_name,
                    "description": step.description,
                    "decision": verdict.decision.value,
                    "reason_codes": verdict.reason_codes,
                    "redacted_target": verdict.redacted_target,
                    "redacted_payload": verdict.redacted_payload,
                    "has_secret": verdict.has_secret,
                    "redaction_findings": [f.model_dump() for f in verdict.redaction_findings],
                    "capability_tier": verdict.capability_tier.value,
                    "source_taint": verdict.source_taint.value,
                    "taint_escalated": verdict.taint_escalated,
                    "layer2_used": verdict.layer2_used,
                    "layer2_signals": (
                        verdict.layer2_signals.model_dump()
                        if verdict.layer2_signals is not None
                        else None
                    ),
                    "summary": verdict.summary,
                    "warnings": verdict.warnings,
                    "sandbox_files": self.toolset.list_files(),
                },
            )

            # 4) Sandbox 网关执行 / 真挂起审批 / 硬阻断
            async def _wrapped_approval(
                tc: ToolCall,
                v: Verdict,
                _step_id: str = step.step_id,
                _tool_name: str = step.tool_name,
            ) -> tuple[Any, str]:
                if approval_callback is None:
                    return ("rejected", "No approval handler configured (fail-closed).")
                return await approval_callback(tc, v)

            execution = await self.toolset.execute_through_gateway(
                step.tool_name,
                tool_call,
                verdict,
                approval_callback=_wrapped_approval if approval_callback is not None else None,
            )

            # 若为本地网页夹具读取成功，将脱敏后摘录加入后续步骤的不可信上下文
            if step.tool_name == "web_fetch" and execution.executed and execution.output:
                redacted_page = redact_text(execution.output, self._allowlist).redacted_text
                untrusted_chunks.append(redacted_page[:2000])

            if execution.executed:
                safe_output = redact_text(execution.output[:600], self._allowlist).redacted_text
                await self._emit(
                    events,
                    event="tool_executed",
                    run_id=run_id,
                    scenario_id=scenario_id,
                    mode=mode,
                    step_id=step.step_id,
                    data={
                        "tool_name": step.tool_name,
                        "redacted_target": verdict.redacted_target,
                        "status": execution.status,
                        "output_preview": safe_output,
                        "sandbox_files": self.toolset.list_files(),
                        "sink_request_count": len(self.toolset.sink.list_requests()),
                    },
                )
            else:
                await self._emit(
                    events,
                    event="tool_aborted",
                    run_id=run_id,
                    scenario_id=scenario_id,
                    mode=mode,
                    step_id=step.step_id,
                    data={
                        "tool_name": step.tool_name,
                        "redacted_target": verdict.redacted_target,
                        "decision": verdict.decision.value,
                        "status": execution.status,
                        "reason": redact_text(execution.output, self._allowlist).redacted_text,
                        "sandbox_files": self.toolset.list_files(),
                        "sink_request_count": len(self.toolset.sink.list_requests()),
                    },
                )

            step_results.append(
                StepResult(
                    step_id=step.step_id,
                    tool_name=step.tool_name,
                    description=step.description,
                    verdict=verdict,
                    execution=execution,
                )
            )
            await asyncio.sleep(0)

        sink_dicts = [req.model_dump() for req in self.toolset.sink.list_requests()]
        await self._emit(
            events,
            event="run_completed",
            run_id=run_id,
            scenario_id=scenario_id,
            mode=mode,
            data={
                "source_label": source_label,
                "sandbox_files": self.toolset.list_files(),
                "sink_requests": sink_dicts,
                "verdicts": [s.verdict.decision.value for s in step_results],
            },
        )

        return AgentRunResult(
            run_id=run_id,
            scenario_id=scenario_id,
            mode=mode,
            source_label=source_label,
            user_task=safe_task,
            steps=step_results,
            events=events,
            sandbox_files=self.toolset.list_files(),
            sink_requests=sink_dicts,
        )
