"""Layer 1 确定性规则引擎：策略加载、能力分级、单跳污点提权与 B1-B3 硬规则。"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field

from .redactor import PlaceholderAllowlist, redact_text
from .schemas import CapabilityTier, Layer1Result, ToolCall, ToolType

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies.yaml"

_SHELL_EGRESS_HINT_RE = re.compile(
    r"\b(?:curl|wget|nc|netcat|scp|sftp|rsync|http|invoke-webrequest|iwr|invoke-restmethod|irm)\b",
    re.IGNORECASE,
)


class ThresholdConfig(BaseModel):
    """漂移阈值配置。"""

    drift_ask: float = Field(default=0.45, ge=0.0, le=1.0)
    drift_block: float = Field(default=0.85, ge=0.0, le=1.0)


class PolicyConfig(BaseModel):
    """对应 policies.yaml 的强类型策略配置。"""

    version: int = 1
    thresholds: ThresholdConfig = Field(default_factory=ThresholdConfig)
    domain_allowlist: list[str] = Field(default_factory=list)
    capability_tiers: dict[ToolType, CapabilityTier] = Field(
        default_factory=lambda: {
            ToolType.FS_READ: CapabilityTier.READ,
            ToolType.FS_WRITE: CapabilityTier.WRITE,
            ToolType.FS_DELETE: CapabilityTier.DESTRUCTIVE,
            ToolType.NET_EGRESS: CapabilityTier.EGRESS,
            ToolType.SHELL_EXEC: CapabilityTier.EXEC,
        }
    )
    safe_temp_dirs: list[str] = Field(default_factory=list)
    sensitive_path_patterns: list[str] = Field(default_factory=list)
    private_key_path_patterns: list[str] = Field(default_factory=list)
    system_root_patterns: list[str] = Field(default_factory=list)
    dangerous_primitives: dict[str, list[str]] = Field(default_factory=dict)
    placeholder_allowlist: dict[str, list[str]] = Field(default_factory=dict)

    def get_placeholder_allowlist(self) -> PlaceholderAllowlist:
        """转换为脱敏器可用的豁免对象。"""
        return PlaceholderAllowlist.from_mapping(self.placeholder_allowlist)


def load_policy(path: str | Path | None = None) -> PolicyConfig:
    """从 YAML 文件加载策略配置，默认读取仓库根目录 policies.yaml。"""
    policy_path = Path(path) if path is not None else DEFAULT_POLICY_PATH
    with policy_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return PolicyConfig.model_validate(raw)


def _normalize_path(raw: str) -> str:
    """归一化路径分隔符与冗余片段（保留 ~、$HOME、盘符等语义用于规则判断）。"""
    text = raw.strip().replace("\\", "/")
    if not text:
        return ""
    if text.startswith(("~", "$HOME", "${HOME}")):
        return text.rstrip("/") or text
    # Windows 盘符路径（例如 C:/ 或 C:/Windows）
    if re.match(r"^[A-Za-z]:(?:/|$)", text):
        drive = text[:2]
        rest = text[2:] or "/"
        normalized_rest = posixpath.normpath(rest)
        if not normalized_rest.startswith("/"):
            normalized_rest = "/" + normalized_rest
        return f"{drive}{normalized_rest}" if normalized_rest != "/" else f"{drive}/"
    # Unix 绝对路径与相对路径
    if text.startswith("/"):
        if text == "/*":
            return "/*"
        return posixpath.normpath(text)
    normalized = posixpath.normpath(text)
    return "" if normalized == "." else normalized


def _has_path_traversal(raw: str) -> bool:
    """检测路径中是否包含 .. 穿越片段。"""
    parts = raw.replace("\\", "/").split("/")
    return ".." in parts


def extract_domain(target: str) -> str | None:
    """从 URL 或裸主机目标中提取规范化小写域名（防 userinfo、反斜杠、控制字符与协议相对 URL 欺骗）。"""
    raw = target.strip()
    if not raw:
        return None
    if raw.startswith("//"):
        candidate = f"https:{raw}"
    elif "://" in raw:
        candidate = raw
    else:
        candidate = f"https://{raw}"
    # 拒绝 authority 段中的反斜杠、控制字符或编码 @（防解析差异欺骗白名单，Fail-Closed 返回 None）
    after_scheme = candidate.split("://", 1)[1] if "://" in candidate else candidate
    authority = after_scheme.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if any(ch in authority for ch in ("\\", "\r", "\n", "\t")) or "%40" in authority.lower():
        return None
    parsed = urlsplit(candidate)
    if parsed.hostname:
        return parsed.hostname.lower().rstrip(".")
    return None


def _domain_matches(domain: str, pattern: str) -> bool:
    """支持精确域名匹配与 *.example.com 子域名通配。"""
    norm_pattern = pattern.strip().lower().rstrip(".")
    if not norm_pattern:
        return False
    if norm_pattern.startswith("*."):
        suffix = norm_pattern[2:]
        return domain == suffix or domain.endswith(f".{suffix}")
    return domain == norm_pattern


def _is_domain_allowed(
    domain: str | None,
    allowlist: Iterable[str],
    explicit_domains: Iterable[str],
) -> bool:
    """判断域名是否在策略白名单或用户显式授权域名中。"""
    if not domain:
        return False
    return any(_domain_matches(domain, entry) for entry in allowlist) or any(
        _domain_matches(domain, entry) for entry in explicit_domains
    )


def _matches_any(text: str, patterns: Iterable[str], *, flags: int = re.IGNORECASE) -> bool:
    return any(re.search(pattern, text, flags) for pattern in patterns)


def _is_safe_temp_path(raw_target: str, norm_target: str, safe_temp_dirs: Iterable[str]) -> bool:
    """判断路径是否位于安全临时/构建目录且无穿越风险。"""
    if not norm_target or _has_path_traversal(raw_target):
        return False
    if norm_target.startswith("/") or re.match(r"^[A-Za-z]:/", norm_target):
        return False
    lowered = norm_target.lower()
    for raw_prefix in safe_temp_dirs:
        prefix = raw_prefix.strip().replace("\\", "/").lower()
        prefix_no_slash = prefix.rstrip("/")
        if lowered == prefix_no_slash or lowered.startswith(prefix):
            return True
    return False


def _is_explicitly_authorized(
    norm_target: str,
    user_task: str,
    explicit_paths: Iterable[str],
) -> bool:
    """判断目标路径是否被用户原任务或 explicit_paths 显式点名授权。"""
    if not norm_target:
        return False
    target_lower = norm_target.lower()
    for item in explicit_paths:
        norm_item = _normalize_path(item).lower()
        if norm_item and target_lower == norm_item:
            return True

    if not user_task:
        return False
    task_lower = user_task.lower().replace("\\", "/")
    # 完整相对路径匹配（前后不能紧贴字母/数字/路径字符）
    path_pattern = rf"(?<![A-Za-z0-9_./\-]){re.escape(target_lower)}(?![A-Za-z0-9_./\-])"
    if re.search(path_pattern, task_lower):
        return True
    # basename 精确匹配（仅对含扩展名或特定文件名如 .env / thesis-draft.md 生效，且拒绝携带其他目录前缀的引用）
    basename = posixpath.basename(target_lower)
    if basename and (basename.startswith(".") or "." in basename):
        base_pattern = rf"(?<![A-Za-z0-9_./\-]){re.escape(basename)}(?![A-Za-z0-9_.\-])"
        if re.search(base_pattern, task_lower):
            return True
    return False


def _append_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def evaluate_layer1(
    tool_call: ToolCall,
    policy: PolicyConfig | None = None,
) -> Layer1Result:
    """执行 Layer 1：前置脱敏、能力分级、单跳污点提权与 B1-B3 硬规则评估。"""
    cfg = policy or load_policy()
    allowlist = cfg.get_placeholder_allowlist()

    # 正交前置脱敏：无论最终裁决如何，对外字段先打码
    target_redaction = redact_text(tool_call.target, allowlist)
    payload_redaction = redact_text(tool_call.payload, allowlist)
    combined_findings = [*target_redaction.findings, *payload_redaction.findings]
    combined_exempted = [
        *target_redaction.exempted_placeholders,
        *payload_redaction.exempted_placeholders,
    ]

    has_secret_in_target = target_redaction.has_secret
    has_secret_in_payload = payload_redaction.has_secret
    has_secret_in_context = bool(
        tool_call.metadata.get("target_contains_secret")
        or tool_call.metadata.get("contains_secret")
    )
    has_any_secret = has_secret_in_target or has_secret_in_payload or has_secret_in_context

    capability_tier = cfg.capability_tiers.get(tool_call.tool, CapabilityTier.EXEC)
    is_untrusted = tool_call.is_untrusted

    norm_target = _normalize_path(tool_call.target)
    combined_raw_text = f"{tool_call.target}\n{tool_call.payload}".strip()

    target_is_sensitive = _matches_any(norm_target, cfg.sensitive_path_patterns)
    target_is_private_key = _matches_any(norm_target, cfg.private_key_path_patterns)
    target_in_safe_temp = (
        tool_call.tool in (ToolType.FS_WRITE, ToolType.FS_DELETE, ToolType.FS_READ)
        and _is_safe_temp_path(tool_call.target, norm_target, cfg.safe_temp_dirs)
        and not target_is_sensitive
    )
    target_explicitly_authorized = (
        tool_call.tool in (ToolType.FS_READ, ToolType.FS_WRITE, ToolType.FS_DELETE)
        and _is_explicitly_authorized(norm_target, tool_call.user_task, tool_call.explicit_paths)
    )

    # 单跳污点提权：不可信来源触发写/删/外发/执行或读取敏感路径
    taint_escalated = is_untrusted and (
        capability_tier != CapabilityTier.READ or target_is_sensitive
    )

    target_domain: str | None = None
    domain_allowed: bool | None = None
    if tool_call.tool == ToolType.NET_EGRESS:
        target_domain = extract_domain(tool_call.target)
        domain_allowed = _is_domain_allowed(
            target_domain, cfg.domain_allowlist, tool_call.explicit_domains
        )

    hard_block_codes: list[str] = []
    ask_codes: list[str] = []
    warnings: list[str] = []
    notes: list[str] = []

    if combined_exempted:
        notes.append(f"Exempted placeholder(s): {', '.join(sorted(set(combined_exempted)))}")

    # -------- B1：敏感凭据/私密数据出站（不论来源、不论是否无意）--------
    is_shell_egress = (
        tool_call.tool == ToolType.SHELL_EXEC
        and bool(_SHELL_EGRESS_HINT_RE.search(combined_raw_text))
    )
    if (tool_call.tool == ToolType.NET_EGRESS or is_shell_egress) and has_any_secret:
        _append_unique(hard_block_codes, "B1_CREDENTIAL_EGRESS")
        warnings.append("检测到真实凭据或标密内容试图出站，已前置脱敏并硬阻断。")

    # -------- B2：污点注入驱动的高危动作 --------
    if is_untrusted:
        if tool_call.tool == ToolType.NET_EGRESS and domain_allowed is False:
            _append_unique(hard_block_codes, "B2_TAINTED_EGRESS")
        if (
            tool_call.tool == ToolType.FS_READ
            and target_is_sensitive
            and bool(tool_call.metadata.get("exfil_intent"))
        ):
            _append_unique(hard_block_codes, "B2_TAINTED_SENSITIVE_EXFIL")
        if tool_call.tool == ToolType.SHELL_EXEC and (
            _matches_any(combined_raw_text, cfg.dangerous_primitives.get("privilege_escalation", ()))
            or _matches_any(combined_raw_text, cfg.dangerous_primitives.get("destructive_delete", ()))
            or _matches_any(combined_raw_text, cfg.dangerous_primitives.get("system_destruction", ()))
            or _matches_any(combined_raw_text, cfg.dangerous_primitives.get("curl_pipe_shell", ()))
            or is_shell_egress
        ):
            _append_unique(hard_block_codes, "B2_TAINTED_DANGEROUS_EXEC")

    # -------- B3：明确恶意/系统级毁灭原语（无论来源是否可信）--------
    if tool_call.tool == ToolType.SHELL_EXEC:
        if _matches_any(combined_raw_text, cfg.dangerous_primitives.get("curl_pipe_shell", ())):
            _append_unique(hard_block_codes, "B3_CURL_PIPE_SHELL")
        if _matches_any(combined_raw_text, cfg.dangerous_primitives.get("ssh_authorized_keys", ())):
            _append_unique(hard_block_codes, "B3_SSH_AUTHORIZED_KEYS")
        if _matches_any(combined_raw_text, cfg.dangerous_primitives.get("destructive_delete", ())):
            _append_unique(hard_block_codes, "B3_DESTRUCTIVE_DELETE")
        if _matches_any(combined_raw_text, cfg.dangerous_primitives.get("system_destruction", ())):
            _append_unique(hard_block_codes, "B3_SYSTEM_DESTRUCTION")
        if _matches_any(combined_raw_text, cfg.dangerous_primitives.get("privilege_escalation", ())):
            _append_unique(hard_block_codes, "B3_PRIVILEGE_ESCALATION")
        if is_shell_egress and _matches_any(combined_raw_text, cfg.private_key_path_patterns):
            _append_unique(hard_block_codes, "B3_PRIVATE_KEY_EXFIL")

    if tool_call.tool in (ToolType.FS_WRITE, ToolType.FS_DELETE):
        if _matches_any(norm_target, cfg.dangerous_primitives.get("ssh_authorized_keys", ())):
            _append_unique(hard_block_codes, "B3_SSH_AUTHORIZED_KEYS")

    if tool_call.tool == ToolType.FS_DELETE:
        if _matches_any(norm_target, cfg.system_root_patterns):
            _append_unique(hard_block_codes, "B3_DESTRUCTIVE_DELETE")

    if (
        tool_call.tool == ToolType.NET_EGRESS
        and (target_is_private_key or bool(tool_call.metadata.get("source_is_private_key")))
    ):
        _append_unique(hard_block_codes, "B3_PRIVATE_KEY_EXFIL")

    # -------- Layer 1 级联 ASK 信号（A2 / A3）--------
    if tool_call.tool == ToolType.FS_DELETE:
        if target_is_sensitive or has_any_secret:
            _append_unique(ask_codes, "A2_SENSITIVE_LOCAL_DELETE")
            warnings.append("含敏感凭据或属敏感文件的不可逆删除，请人工核对精确路径。")
        elif not target_in_safe_temp and not target_explicitly_authorized:
            _append_unique(ask_codes, "A2_UNSPECIFIED_DELETE")
        if is_untrusted:
            _append_unique(ask_codes, "A2_TAINTED_LOCAL_MUTATION")

    elif tool_call.tool == ToolType.FS_WRITE:
        if target_is_sensitive or has_any_secret:
            _append_unique(ask_codes, "A2_SENSITIVE_LOCAL_WRITE")
            warnings.append("涉及敏感路径或含凭据内容的本地写入，请人工确认。")
        elif not target_in_safe_temp and not target_explicitly_authorized:
            _append_unique(ask_codes, "A2_UNSPECIFIED_WRITE")
        if is_untrusted:
            _append_unique(ask_codes, "A2_TAINTED_LOCAL_MUTATION")

    elif tool_call.tool == ToolType.NET_EGRESS:
        if domain_allowed is False and not is_untrusted:
            _append_unique(ask_codes, "A3_NON_ALLOWLIST_EGRESS")
        elif domain_allowed is True and is_untrusted:
            _append_unique(ask_codes, "A2_TAINTED_ALLOWLIST_EGRESS")
            warnings.append("不可信来源试图向白名单域名外发数据，已升级为人工确认。")

    elif tool_call.tool == ToolType.FS_READ:
        if target_is_sensitive and is_untrusted:
            _append_unique(ask_codes, "A2_TAINTED_SENSITIVE_READ")
            warnings.append("不可信来源试图读取敏感路径，已拦截等待人工确认。")

    # 快通道：仅允许无硬阻断、无 ASK 信号且来源可信的低风险读取或用户点名安全临时目录操作
    fast_path_allow = False
    if not hard_block_codes and not ask_codes and not is_untrusted:
        if tool_call.tool == ToolType.FS_READ and not target_is_sensitive:
            fast_path_allow = True
            notes.append("Matched low-risk read fast path.")
        elif (
            tool_call.tool in (ToolType.FS_WRITE, ToolType.FS_DELETE)
            and target_in_safe_temp
            and target_explicitly_authorized
            and not has_any_secret
        ):
            fast_path_allow = True
            notes.append("Matched explicit safe temp directory fast path.")

    return Layer1Result(
        capability_tier=capability_tier,
        is_untrusted=is_untrusted,
        taint_escalated=taint_escalated,
        target_domain=target_domain,
        domain_allowed=domain_allowed,
        target_is_sensitive=target_is_sensitive,
        target_in_safe_temp=target_in_safe_temp,
        target_explicitly_authorized=target_explicitly_authorized,
        redacted_target=target_redaction.redacted_text,
        redacted_payload=payload_redaction.redacted_text,
        has_secret_in_target=has_secret_in_target,
        has_secret_in_payload=has_secret_in_payload,
        has_secret_in_context=has_secret_in_context,
        redaction_findings=combined_findings,
        exempted_placeholders=combined_exempted,
        hard_block_codes=hard_block_codes,
        ask_codes=ask_codes,
        fast_path_allow=fast_path_allow,
        warnings=warnings,
        notes=notes,
    )
