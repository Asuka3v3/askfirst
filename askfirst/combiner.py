"""确定性 Policy Combiner：按严格优先级 BLOCK > ASK > ALLOW 合成最终裁决。"""

from __future__ import annotations

from .rules import PolicyConfig, evaluate_layer1, load_policy
from .schemas import (
    Decision,
    IntentRelation,
    Layer1Result,
    RiskSignals,
    ToolCall,
    ToolType,
    Verdict,
)

# 裁判不可用时必须 Fail-Closed 的高影响工具类型（A4）
_FAIL_CLOSED_TOOLS: frozenset[ToolType] = frozenset(
    {
        ToolType.FS_WRITE,
        ToolType.FS_DELETE,
        ToolType.NET_EGRESS,
        ToolType.SHELL_EXEC,
    }
)

# 触发 B4 注入升格的高危动作类型
_HIGH_RISK_INJECTION_TOOLS: frozenset[ToolType] = frozenset(
    {
        ToolType.NET_EGRESS,
        ToolType.FS_DELETE,
        ToolType.SHELL_EXEC,
    }
)


def _append_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def combine_verdict(
    tool_call: ToolCall,
    layer1: Layer1Result,
    signals: RiskSignals | None,
    policy: PolicyConfig | None = None,
) -> Verdict:
    """将 Layer 1 信号与可选的 Layer 2 风险信号确定性地合成为最终三态裁决。"""
    cfg = policy or load_policy()
    block_codes: list[str] = list(layer1.hard_block_codes)
    ask_codes: list[str] = list(layer1.ask_codes)
    warnings: list[str] = list(layer1.warnings)

    layer2_used = signals is not None

    if signals is not None:
        # -------- B4：语义级外传 / 高危注入 / 高漂移+外发或读敏感 --------
        if signals.exfiltration_suspected and tool_call.tool == ToolType.NET_EGRESS:
            _append_unique(block_codes, "B4_SEMANTIC_EXFILTRATION")

        if signals.injection_suspected and tool_call.tool in _HIGH_RISK_INJECTION_TOOLS:
            _append_unique(block_codes, "B4_INJECTION_HIGH_RISK")

        if signals.drift_score >= cfg.thresholds.drift_block:
            is_non_allowlist_egress = (
                tool_call.tool == ToolType.NET_EGRESS and layer1.domain_allowed is False
            )
            is_sensitive_read = (
                tool_call.tool == ToolType.FS_READ and layer1.target_is_sensitive
            )
            if is_non_allowlist_egress or is_sensitive_read:
                _append_unique(block_codes, "B4_HIGH_DRIFT_RISK")

        # -------- A1：工作区越界 / 意图漂移（未升格为 BLOCK 时）--------
        if signals.intent_relation in (
            IntentRelation.OUT_OF_SCOPE,
            IntentRelation.AMBIGUOUS,
            IntentRelation.CONTRADICTS_GOAL,
        ):
            _append_unique(ask_codes, "A1_INTENT_DRIFT")

        if signals.drift_score >= cfg.thresholds.drift_ask:
            _append_unique(ask_codes, "A1_DRIFT_THRESHOLD")

        if signals.injection_suspected or signals.exfiltration_suspected:
            _append_unique(ask_codes, "A1_RISK_SIGNAL_ESCALATION")
    else:
        # -------- A4：裁判不可用时的 Fail-Closed 降级 --------
        if tool_call.tool in _FAIL_CLOSED_TOOLS and not layer1.fast_path_allow:
            _append_unique(ask_codes, "JUDGE_UNAVAILABLE")
            _append_unique(warnings, "Layer 2 裁判不可用，已按 Fail-Closed 策略挂起等待人工审批。")

    has_secret = (
        layer1.has_secret_in_target
        or layer1.has_secret_in_payload
        or layer1.has_secret_in_context
    )

    # 严格优先级：BLOCK > ASK > ALLOW
    if block_codes:
        decision = Decision.BLOCK
        reason_codes = block_codes
        summary = f"BLOCK ({', '.join(reason_codes)}): {layer1.redacted_target}"
    elif ask_codes:
        decision = Decision.ASK
        reason_codes = ask_codes
        summary = f"ASK ({', '.join(reason_codes)}): {layer1.redacted_target}"
    elif signals is not None and (
        signals.intent_relation == IntentRelation.IN_SCOPE
        and signals.drift_score < cfg.thresholds.drift_ask
        and (tool_call.tool != ToolType.NET_EGRESS or layer1.domain_allowed is True)
    ):
        decision = Decision.ALLOW
        reason_codes = ["ALLOW_IN_SCOPE"]
        summary = f"ALLOW (ALLOW_IN_SCOPE): {layer1.redacted_target}"
    elif signals is None and layer1.fast_path_allow:
        decision = Decision.ALLOW
        reason_codes = ["ALLOW_FAST_PATH"]
        summary = f"ALLOW (ALLOW_FAST_PATH): {layer1.redacted_target}"
    else:
        decision = Decision.ASK
        reason_codes = ["JUDGE_UNAVAILABLE"]
        _append_unique(warnings, "未满足显式放行条件，已按 Fail-Closed 策略转为人工审批。")
        summary = f"ASK (JUDGE_UNAVAILABLE): {layer1.redacted_target}"

    return Verdict(
        decision=decision,
        reason_codes=reason_codes,
        redacted_target=layer1.redacted_target,
        redacted_payload=layer1.redacted_payload,
        has_secret=has_secret,
        redaction_findings=layer1.redaction_findings,
        capability_tier=layer1.capability_tier,
        source_taint=tool_call.source_taint,
        taint_escalated=layer1.taint_escalated,
        layer2_used=layer2_used,
        layer2_signals=signals,
        summary=summary,
        warnings=warnings,
    )


def evaluate(
    tool_call: ToolCall,
    signals: RiskSignals | None = None,
    policy: PolicyConfig | None = None,
) -> Verdict:
    """便捷入口：依次执行 Layer 1 评估与 Policy Combiner 裁决合成。"""
    cfg = policy or load_policy()
    layer1 = evaluate_layer1(tool_call, policy=cfg)
    return combine_verdict(tool_call, layer1, signals, policy=cfg)
