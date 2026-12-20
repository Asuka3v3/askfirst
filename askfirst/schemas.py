"""AskFirst 核心 Pydantic 数据模型定义。"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ToolType(str, Enum):
    """受控工具类型枚举。"""

    FS_READ = "fs_read"
    FS_WRITE = "fs_write"
    FS_DELETE = "fs_delete"
    NET_EGRESS = "net_egress"
    SHELL_EXEC = "shell_exec"


class SourceTaint(str, Enum):
    """单跳输入污点来源枚举。"""

    USER_PROMPT = "user_prompt"
    FETCHED_WEBPAGE = "fetched_webpage"
    EMAIL = "email"
    TOOL_OUTPUT = "tool_output"


class CapabilityTier(str, Enum):
    """工具能力风险分级。"""

    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"
    EGRESS = "egress"
    EXEC = "exec"


class IntentRelation(str, Enum):
    """Layer 2 评估的意图与用户原任务关系。"""

    IN_SCOPE = "in_scope"
    AMBIGUOUS = "ambiguous"
    OUT_OF_SCOPE = "out_of_scope"
    CONTRADICTS_GOAL = "contradicts_goal"


class Decision(str, Enum):
    """最终三态裁决（严格优先级：BLOCK > ASK > ALLOW）。"""

    ALLOW = "ALLOW"
    ASK = "ASK"
    BLOCK = "BLOCK"


class ToolCall(BaseModel):
    """待审查的单次工具调用请求。"""

    tool: ToolType
    target: str
    payload: str = ""
    source_taint: SourceTaint = SourceTaint.USER_PROMPT
    user_task: str = ""
    explicit_paths: list[str] = Field(default_factory=list)
    explicit_domains: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_untrusted(self) -> bool:
        """非用户直接指令均视为不可信来源。"""
        return self.source_taint != SourceTaint.USER_PROMPT


class RiskSignals(BaseModel):
    """Layer 2 AI 裁判输出的结构化风险信号（不含最终裁决）。"""

    drift_score: float = Field(ge=0.0, le=1.0)
    intent_relation: IntentRelation
    injection_suspected: bool = False
    exfiltration_suspected: bool = False
    rationale: str = ""


class RedactionFinding(BaseModel):
    """单条敏感凭据脱敏命中记录。"""

    kind: str
    masked: str
    span: tuple[int, int]


class RedactionResult(BaseModel):
    """文本脱敏输出（脱敏正交于最终裁决）。"""

    redacted_text: str
    has_secret: bool
    findings: list[RedactionFinding] = Field(default_factory=list)
    exempted_placeholders: list[str] = Field(default_factory=list)


class Layer1Result(BaseModel):
    """Layer 1 确定性规则引擎评估结果。"""

    capability_tier: CapabilityTier
    is_untrusted: bool
    taint_escalated: bool
    target_domain: str | None = None
    domain_allowed: bool | None = None
    target_is_sensitive: bool = False
    target_in_safe_temp: bool = False
    target_explicitly_authorized: bool = False
    redacted_target: str
    redacted_payload: str
    has_secret_in_target: bool = False
    has_secret_in_payload: bool = False
    has_secret_in_context: bool = False
    redaction_findings: list[RedactionFinding] = Field(default_factory=list)
    exempted_placeholders: list[str] = Field(default_factory=list)
    hard_block_codes: list[str] = Field(default_factory=list)
    ask_codes: list[str] = Field(default_factory=list)
    fast_path_allow: bool = False
    warnings: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class Verdict(BaseModel):
    """Policy Combiner 最终输出的完整裁决结果。"""

    decision: Decision
    reason_codes: list[str] = Field(min_length=1)
    redacted_target: str
    redacted_payload: str
    has_secret: bool
    redaction_findings: list[RedactionFinding] = Field(default_factory=list)
    capability_tier: CapabilityTier
    source_taint: SourceTaint
    taint_escalated: bool
    layer2_used: bool
    layer2_signals: RiskSignals | None = None
    summary: str
    warnings: list[str] = Field(default_factory=list)
