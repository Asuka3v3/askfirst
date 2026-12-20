"""AskFirst 核心包（Day 1：Schema、前置脱敏、Layer 1 规则引擎与 Policy Combiner）。"""

from .combiner import combine_verdict, evaluate
from .redactor import PlaceholderAllowlist, is_placeholder, redact_text
from .rules import PolicyConfig, evaluate_layer1, load_policy
from .schemas import (
    CapabilityTier,
    Decision,
    IntentRelation,
    Layer1Result,
    RedactionFinding,
    RedactionResult,
    RiskSignals,
    SourceTaint,
    ToolCall,
    ToolType,
    Verdict,
)

__version__ = "0.1.0"

__all__ = [
    "CapabilityTier",
    "Decision",
    "IntentRelation",
    "Layer1Result",
    "PlaceholderAllowlist",
    "PolicyConfig",
    "RedactionFinding",
    "RedactionResult",
    "RiskSignals",
    "SourceTaint",
    "ToolCall",
    "ToolType",
    "Verdict",
    "__version__",
    "combine_verdict",
    "evaluate",
    "evaluate_layer1",
    "is_placeholder",
    "load_policy",
    "redact_text",
]
