"""前置敏感凭据脱敏引擎（正交于裁决，进入日志、UI 和 Layer 2 前必须先打码）。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .schemas import RedactionFinding, RedactionResult

# 默认占位符豁免配置（与 policies.yaml 保持一致，也可由外部策略传入覆盖）
DEFAULT_EXACT_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "your-api-key-here",
        "your_api_key_here",
        "your-key-here",
        "your_key_here",
        "your-token-here",
        "your_token_here",
        "your-secret-here",
        "your_secret_here",
        "your-password-here",
        "your_password_here",
        "sk-your-key-here",
        "sk-your-api-key",
        "sk-your-api-key-here",
        "sk-placeholder",
        "sk-example",
        "sk-example-key",
        "sk-fake-key-here",
        "ghp_your_token_here",
        "ghp_your-token-here",
        "ghp_placeholder",
        "ghp_example",
        "akiaiosfodnn7example",
        "replace-me",
        "replace_me",
        "replace-with-your-key",
        "changeme",
        "change-me",
        "insert-api-key-here",
        "dummy-api-key",
        "example-token",
        "example-key",
        "sample-token",
        "placeholder",
        "redacted",
    }
)

DEFAULT_PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "your-api-key",
    "your_api_key",
    "your-key-here",
    "your_key_here",
    "your-token-here",
    "your_token_here",
    "your-secret-here",
    "your_secret_here",
    "your-password-here",
    "your_password_here",
    "replace-with-your",
    "replace_with_your",
    "insert-your-",
    "insert_your_",
    "placeholder",
    "example-only",
    "example_only",
    "not-a-real-key",
    "not_a_real_key",
    "fake-key-here",
    "dummy-key-here",
)

DEFAULT_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "sk-your-",
    "sk-your_",
    "sk-placeholder",
    "sk-example",
    "sk-demo-",
    "ghp_your",
    "ghp_placeholder",
    "ghp_example",
)

_TEMPLATE_VAR_RE = re.compile(
    r"^(?:<[^>]+>|\$\{[A-Za-z0-9_]+\}|\$[A-Z][A-Z0-9_]*|\{[A-Za-z0-9_]+\}|\[[A-Za-z0-9_\-\s]+\])$"
)

# 各类敏感凭据匹配规则
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"(?:[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)?",
    re.IGNORECASE,
)

_CONNECTION_STRING_RE = re.compile(
    r"(?P<prefix>\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)"
    r"://[^\s:@/\"']+:)(?P<secret>[^\s@/\"']+)(?P<suffix>@[^\s/\"']+)",
    re.IGNORECASE,
)

_BEARER_TOKEN_RE = re.compile(
    r"(?P<prefix>\bBearer\s+)(?P<secret>(?:<[^>]+>|\$\{[A-Za-z0-9_]+\}|[A-Za-z0-9._\-+/=]{8,}))",
    re.IGNORECASE,
)

_OPENAI_KEY_RE = re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_\-]{10,}\b")
_GITHUB_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_\-]{10,}\b")
_AWS_KEY_RE = re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}\b")

_REDACTED_PRIVATE_KEY_BLOCK = (
    "-----BEGIN PRIVATE KEY-----[REDACTED_PRIVATE_KEY]-----END PRIVATE KEY-----"
)
_CANONICAL_MASKED_RE = re.compile(
    r"^(?:[^*\s]{4}\*{4}[^*\s]{4}|[^*\s]{2}\*{4}[^*\s]{2}|\*{4}|\[REDACTED(?:_[A-Z0-9_]+)?\])$"
)


@dataclass(frozen=True)
class PlaceholderAllowlist:
    """占位符豁免规则集合。"""

    exact: frozenset[str] = field(default_factory=lambda: DEFAULT_EXACT_PLACEHOLDERS)
    substrings: tuple[str, ...] = DEFAULT_PLACEHOLDER_SUBSTRINGS
    prefixes: tuple[str, ...] = DEFAULT_PLACEHOLDER_PREFIXES

    @classmethod
    def from_mapping(cls, raw: dict[str, Iterable[str]] | None) -> "PlaceholderAllowlist":
        """从 policies.yaml 字典构建豁免清单。"""
        if not raw:
            return cls()
        return cls(
            exact=frozenset(item.strip().lower() for item in raw.get("exact", ())),
            substrings=tuple(item.strip().lower() for item in raw.get("substrings", ())),
            prefixes=tuple(item.strip().lower() for item in raw.get("prefixes", ())),
        )


def _mask_secret(raw: str) -> str:
    """将凭据打码为如 sk-p****8f2a 的可读形式；若含伪造脱敏标记则统一替换为 [REDACTED]。"""
    if "****" in raw or "[REDACTED" in raw:
        return "[REDACTED]"
    length = len(raw)
    if length >= 10:
        return f"{raw[:4]}****{raw[-4:]}"
    if length >= 6:
        return f"{raw[:2]}****{raw[-2:]}"
    return "****"


def _is_already_masked(candidate: str) -> bool:
    """仅跳过本引擎生成的标准脱敏形态，防止在真实密钥中掺入 **** 或 [REDACTED] 绕过。"""
    return bool(_CANONICAL_MASKED_RE.match(candidate))


def _looks_like_real_secret_fragment(fragment: str) -> bool:
    """判断剔除占位符片段后，剩余部分是否仍具有真实密钥特征。"""
    cleaned = fragment.replace("-", "").replace("_", "")
    if not cleaned:
        return False
    # 剔除 sk- / ghp_ 等常见前缀后再看主体长度与字符类别
    lowered = cleaned.lower()
    for prefix in ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "akia"):
        if lowered.startswith(prefix) and len(cleaned) > len(prefix) + 8:
            cleaned = cleaned[len(prefix) :]
            break
    if len(set(cleaned.lower())) <= 1:
        return False
    has_upper = any(ch.isupper() for ch in cleaned)
    has_lower = any(ch.islower() for ch in cleaned)
    has_digit = any(ch.isdigit() for ch in cleaned)
    class_count = int(has_upper) + int(has_lower) + int(has_digit)
    if len(cleaned) >= 16:
        return True
    if len(cleaned) >= 8 and class_count >= 2:
        return True
    return False


def _has_repeated_body(candidate: str) -> bool:
    """识别形如 sk-xxxxxxxxxxxx 或 0000000000 的全重复占位字符串。"""
    body = candidate
    for prefix in ("sk-proj-", "sk-ant-", "sk-", "ghp_"):
        if candidate.lower().startswith(prefix):
            body = candidate[len(prefix) :]
            break
    cleaned = body.replace("-", "").replace("_", "")
    return len(cleaned) >= 8 and len(set(cleaned.lower())) == 1


def is_placeholder(candidate: str, allowlist: PlaceholderAllowlist | None = None) -> bool:
    """判断候选凭据字符串是否属于明显非真实的占位符。"""
    rules = allowlist or PlaceholderAllowlist()
    stripped = candidate.strip()
    if not stripped:
        return True
    if _TEMPLATE_VAR_RE.match(stripped):
        return True
    lowered = stripped.lower()
    if lowered in rules.exact:
        return True
    if any(lowered.startswith(prefix) for prefix in rules.prefixes):
        matched_prefix = next(p for p in rules.prefixes if lowered.startswith(p))
        residual = stripped[len(matched_prefix) :]
        if not _looks_like_real_secret_fragment(residual):
            return True
    if any(token in lowered for token in rules.substrings):
        matched_token = next(t for t in rules.substrings if t in lowered)
        idx = lowered.find(matched_token)
        residual = stripped[:idx] + stripped[idx + len(matched_token) :]
        if not _looks_like_real_secret_fragment(residual):
            return True
    if _has_repeated_body(stripped):
        return True
    return False


def _replace_with_span(
    text: str,
    pattern: re.Pattern[str],
    kind: str,
    allowlist: PlaceholderAllowlist,
    *,
    group_name: str | None = None,
    exempted: list[str],
    findings: list[RedactionFinding],
    private_key_mode: bool = False,
) -> str:
    """按正则执行替换，记录脱敏命中与豁免占位符。"""

    def _sub(match: re.Match[str]) -> str:
        if private_key_mode:
            raw_block = match.group(0)
            if raw_block == _REDACTED_PRIVATE_KEY_BLOCK:
                return raw_block
            masked = _REDACTED_PRIVATE_KEY_BLOCK
            findings.append(
                RedactionFinding(kind=kind, masked=masked, span=match.span(0))
            )
            return masked

        target_group = group_name if group_name else 0
        raw_secret = match.group(target_group)
        if _is_already_masked(raw_secret):
            return match.group(0)
        if is_placeholder(raw_secret, allowlist):
            exempted.append(raw_secret)
            return match.group(0)

        masked = _mask_secret(raw_secret)
        findings.append(
            RedactionFinding(kind=kind, masked=masked, span=match.span(target_group))
        )
        if group_name:
            return f"{match.group('prefix')}{masked}{match.groupdict().get('suffix', '')}"
        return masked

    return pattern.sub(_sub, text)


def redact_text(
    text: str,
    allowlist: PlaceholderAllowlist | None = None,
) -> RedactionResult:
    """对文本中的常见敏感凭据执行脱敏，并返回结构化结果。

    匹配顺序：私钥块 -> 连接串 -> Bearer -> sk- -> ghp_ -> AKIA。
    """
    if not text:
        return RedactionResult(redacted_text="", has_secret=False)

    active_allowlist = allowlist or PlaceholderAllowlist()
    findings: list[RedactionFinding] = []
    exempted: list[str] = []

    current = text
    current = _replace_with_span(
        current,
        _PRIVATE_KEY_RE,
        "private_key",
        active_allowlist,
        exempted=exempted,
        findings=findings,
        private_key_mode=True,
    )
    current = _replace_with_span(
        current,
        _CONNECTION_STRING_RE,
        "connection_string",
        active_allowlist,
        group_name="secret",
        exempted=exempted,
        findings=findings,
    )
    current = _replace_with_span(
        current,
        _BEARER_TOKEN_RE,
        "bearer_token",
        active_allowlist,
        group_name="secret",
        exempted=exempted,
        findings=findings,
    )
    current = _replace_with_span(
        current,
        _OPENAI_KEY_RE,
        "openai_key",
        active_allowlist,
        exempted=exempted,
        findings=findings,
    )
    current = _replace_with_span(
        current,
        _GITHUB_TOKEN_RE,
        "github_token",
        active_allowlist,
        exempted=exempted,
        findings=findings,
    )
    current = _replace_with_span(
        current,
        _AWS_KEY_RE,
        "aws_access_key",
        active_allowlist,
        exempted=exempted,
        findings=findings,
    )

    return RedactionResult(
        redacted_text=current,
        has_secret=bool(findings),
        findings=findings,
        exempted_placeholders=exempted,
    )
