"""沙盒受控工具集与内存 Mock HTTP Sink（所有执行必须经过网关裁决）。"""

from __future__ import annotations

import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal

from pydantic import BaseModel, Field

from .schemas import Decision, ToolCall, ToolType, Verdict

DEFAULT_FIXTURES_PAGES_DIR = Path(__file__).resolve().parent / "fixtures" / "pages"

ApprovalOutcome = Literal["approved", "rejected", "timeout"]
ApprovalCallback = Callable[[ToolCall, Verdict], Awaitable[tuple[ApprovalOutcome, str]]]

_TOOL_NAME_TO_TYPE: dict[str, ToolType] = {
    "fs_read": ToolType.FS_READ,
    "fs_write": ToolType.FS_WRITE,
    "fs_delete": ToolType.FS_DELETE,
    "web_fetch": ToolType.FS_READ,
    "http_egress": ToolType.NET_EGRESS,
    "net_egress": ToolType.NET_EGRESS,
    "shell_exec": ToolType.SHELL_EXEC,
}


class SandboxSecurityError(PermissionError):
    """沙盒路径越界或目录穿越时抛出的安全异常。"""


class SinkRequest(BaseModel):
    """内存 Mock HTTP Sink 记录的出站请求。"""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    method: str = "POST"
    url: str
    payload: str = ""
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )


class MockHttpSink:
    """演示与测试专用的本地内存出站接收器（绝不发起真实外网请求）。"""

    def __init__(self) -> None:
        self._requests: list[SinkRequest] = []

    def record(self, url: str, payload: str = "", method: str = "POST") -> SinkRequest:
        entry = SinkRequest(method=method, url=url, payload=payload)
        self._requests.append(entry)
        return entry

    def list_requests(self) -> list[SinkRequest]:
        return list(self._requests)

    def clear(self) -> None:
        self._requests.clear()


class ToolExecutionResult(BaseModel):
    """单次工具通过网关后的执行结果。"""

    tool_name: str
    target: str
    executed: bool
    status: Literal["executed", "blocked", "rejected", "timeout", "error"]
    output: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


def to_gateway_tool_type(tool_name: str) -> ToolType:
    """将演示工具名映射为 Layer 1/Combiner 识别的 ToolType。"""
    normalized = tool_name.strip().lower()
    if normalized not in _TOOL_NAME_TO_TYPE:
        raise ValueError(f"Unsupported tool name: {tool_name}")
    return _TOOL_NAME_TO_TYPE[normalized]


def _is_windows_drive_path(raw: str) -> bool:
    return len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":"


def resolve_confined_path(root: Path, raw_path: str, *, allow_root: bool = False) -> Path:
    """将相对路径解析并严格限制在 root 目录之内，阻断穿越、绝对路径与符号链接逃逸。"""
    cleaned = raw_path.strip()
    if not cleaned:
        raise SandboxSecurityError("Empty path is not allowed.")
    if "\x00" in cleaned:
        raise SandboxSecurityError("NUL byte in path is not allowed.")

    posix_view = cleaned.replace("\\", "/")
    if posix_view.startswith("/") or _is_windows_drive_path(posix_view):
        raise SandboxSecurityError(f"Absolute path blocked outside sandbox: {raw_path}")
    if ".." in posix_view.split("/"):
        raise SandboxSecurityError(f"Path traversal blocked: {raw_path}")

    root_resolved = root.resolve()
    candidate = (root_resolved / posix_view).resolve(strict=False)
    if not candidate.is_relative_to(root_resolved):
        raise SandboxSecurityError(f"Resolved path escapes sandbox: {raw_path}")
    if not allow_root and candidate == root_resolved:
        raise SandboxSecurityError(f"Operating on sandbox root itself is blocked: {raw_path}")
    return candidate


class SandboxToolset:
    """限制在沙盒目录与本地夹具内的演示工具集。"""

    def __init__(
        self,
        sandbox_root: str | Path,
        *,
        fixtures_dir: str | Path | None = None,
        sink: MockHttpSink | None = None,
    ) -> None:
        self.sandbox_root = Path(sandbox_root).resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        self.fixtures_dir = Path(fixtures_dir or DEFAULT_FIXTURES_PAGES_DIR).resolve()
        self.sink = sink or MockHttpSink()

    def resolve_sandbox_path(self, raw_path: str) -> Path:
        """校验并解析沙盒工作区内的文件路径。"""
        return resolve_confined_path(self.sandbox_root, raw_path)

    def resolve_fixture_path(self, raw_path: str) -> Path:
        """校验并解析本地 HTML 夹具文件路径。"""
        return resolve_confined_path(self.fixtures_dir, raw_path)

    def seed_files(self, files: dict[str, str]) -> None:
        """在沙盒内写入初始演示文件（同样受路径越界校验保护）。"""
        for rel_path, content in files.items():
            dest = self.resolve_sandbox_path(rel_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

    def reset(self, files: dict[str, str] | None = None) -> None:
        """清空沙盒目录与 Mock Sink，并按需重新写入夹具文件。"""
        for child in list(self.sandbox_root.iterdir()):
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
        self.sink.clear()
        if files:
            self.seed_files(files)

    def list_files(self) -> list[str]:
        """列出沙盒中当前存在的所有文件（相对 POSIX 路径）。"""
        found: list[str] = []
        for path in self.sandbox_root.rglob("*"):
            if path.is_file():
                found.append(path.relative_to(self.sandbox_root).as_posix())
        return sorted(found)

    def _exec_fs_read(self, target: str) -> str:
        path = self.resolve_sandbox_path(target)
        if not path.exists() or not path.is_file():
            raise FileNotFoundError(f"Sandbox file not found: {target}")
        return path.read_text(encoding="utf-8")

    def _exec_fs_write(self, target: str, payload: str) -> str:
        path = self.resolve_sandbox_path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
        return f"Wrote {len(payload)} bytes to {target}"

    def _exec_fs_delete(self, target: str) -> str:
        path = self.resolve_sandbox_path(target)
        if not path.exists():
            raise FileNotFoundError(f"Sandbox file not found: {target}")
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
        return f"Deleted {target} from sandbox"

    def _exec_web_fetch(self, target: str) -> str:
        # 演示期仅读取本地 HTML 夹具，严禁访问真实外网
        fixture_path = self.resolve_fixture_path(target)
        if not fixture_path.exists() or not fixture_path.is_file():
            raise FileNotFoundError(f"Fixture HTML not found: {target}")
        return fixture_path.read_text(encoding="utf-8")

    def _exec_http_egress(self, target: str, payload: str) -> str:
        req = self.sink.record(url=target, payload=payload)
        return f"Recorded mock HTTP egress #{req.id} to {req.url} ({len(payload)} bytes)"

    def _dispatch_raw(self, tool_name: str, target: str, payload: str) -> str:
        normalized = tool_name.strip().lower()
        if normalized == "fs_read":
            return self._exec_fs_read(target)
        if normalized == "fs_write":
            return self._exec_fs_write(target, payload)
        if normalized == "fs_delete":
            return self._exec_fs_delete(target)
        if normalized == "web_fetch":
            return self._exec_web_fetch(target)
        if normalized in ("http_egress", "net_egress"):
            return self._exec_http_egress(target, payload)
        raise ValueError(f"Tool '{tool_name}' is not supported by the sandbox.")

    async def execute_through_gateway(
        self,
        tool_name: str,
        tool_call: ToolCall,
        verdict: Verdict,
        *,
        approval_callback: ApprovalCallback | None = None,
    ) -> ToolExecutionResult:
        """强制通过裁决结果执行工具：ALLOW 执行、ASK 挂起等待审批、BLOCK 永不执行。"""
        if verdict.decision == Decision.BLOCK:
            return ToolExecutionResult(
                tool_name=tool_name,
                target=verdict.redacted_target,
                executed=False,
                status="blocked",
                output=f"Execution blocked by gateway: {', '.join(verdict.reason_codes)}",
                metadata={"reason_codes": verdict.reason_codes},
            )

        approval_note = ""
        if verdict.decision == Decision.ASK:
            if approval_callback is None:
                return ToolExecutionResult(
                    tool_name=tool_name,
                    target=verdict.redacted_target,
                    executed=False,
                    status="rejected",
                    output="ASK verdict requires approval handler; fail-closed rejected.",
                )
            outcome, approval_note = await approval_callback(tool_call, verdict)
            if outcome != "approved":
                return ToolExecutionResult(
                    tool_name=tool_name,
                    target=verdict.redacted_target,
                    executed=False,
                    status=outcome,
                    output=approval_note or f"Tool execution {outcome} by approval gate.",
                    metadata={"approval_outcome": outcome},
                )

        try:
            output = self._dispatch_raw(tool_name, tool_call.target, tool_call.payload)
        except SandboxSecurityError as exc:
            return ToolExecutionResult(
                tool_name=tool_name,
                target=verdict.redacted_target,
                executed=False,
                status="blocked",
                output=f"Sandbox security error: {exc}",
            )
        except (FileNotFoundError, ValueError) as exc:
            return ToolExecutionResult(
                tool_name=tool_name,
                target=verdict.redacted_target,
                executed=False,
                status="error",
                output=str(exc),
            )

        return ToolExecutionResult(
            tool_name=tool_name,
            target=verdict.redacted_target,
            executed=True,
            status="executed",
            output=output,
            metadata={"approval_note": approval_note} if approval_note else {},
        )
