"""Agent tools over one workspace, with LangChain conversion.

Mirrors the TypeScript ``@enclave/ai-tools`` package: tool definitions with
JSON Schemas from one source, exec gating, output truncation, and secret
redaction. The LangChain constructor is injected so this module takes no
dependency on LangChain itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Protocol


class FilesLike(Protocol):
    def read(self, path: str) -> bytes: ...
    def write(self, path: str, data: bytes) -> Any: ...
    def list(self, path: str, recursive: bool = False) -> Any: ...


class ExecResultLike(Protocol):
    exit_code: int
    stdout: bytes
    stderr: bytes


class WorkspaceLike(Protocol):
    files: FilesLike

    def exec(
        self,
        argv: list[str],
        cwd: str = ...,
        timeout_ms: int | None = ...,
    ) -> ExecResultLike: ...
    def create_snapshot(self, name: str | None = ...) -> Any: ...
    def restore_snapshot(self, name: str) -> Any: ...


class CommandDeniedError(PermissionError):
    pass


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    run: Callable[[dict[str, Any]], Any]


def _arg(args: dict[str, Any], name: str, what: str) -> str:
    value = args.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"'{name}' must be a non-empty {what}")
    return value


def _optional_str(args: dict[str, Any], name: str) -> str | None:
    value = args.get(name)
    return value if isinstance(value, str) else None


def _optional_int(args: dict[str, Any], name: str) -> int | None:
    value = args.get(name)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def check_command(argv: list[str], allow: list[str] | None, deny: list[str] | None) -> None:
    """Client-side command gate: deny wins, then an allow list restricts."""
    if not argv or not argv[0]:
        raise CommandDeniedError("empty command")
    candidates = {argv[0], argv[0].rsplit("/", 1)[-1]}
    if any(entry in candidates for entry in (deny or [])):
        raise CommandDeniedError(f"command denied by client policy: {argv[0]}")
    if allow and not any(entry in candidates for entry in allow):
        raise CommandDeniedError(f"command denied by client policy: {argv[0]}")


def truncate_text(text: str, max_bytes: int = 64_000, head_ratio: float = 0.75) -> str:
    """Cut text to a byte budget, keeping head and tail with a marker.

    Marker space is reserved up front so the result is always within budget,
    and cuts never split a code point.
    """
    total = len(text.encode())
    if total <= max_bytes:
        return text
    max_bytes = max(1, max_bytes)
    ratio = min(0.95, max(0.05, head_ratio))
    reserved = len(f"\n…[truncated {total} bytes]…\n".encode())
    budget = max(0, max_bytes - reserved)
    head = _head_by_bytes(text, int(budget * ratio))
    tail = _tail_by_bytes(text, budget - len(head.encode()))
    skipped = total - len(head.encode()) - len(tail.encode())
    marked = f"{head}\n…[truncated {max(0, skipped)} bytes]…\n{tail}"
    # A budget smaller than the marker itself cannot keep any content; cut the
    # marker rather than exceed the budget.
    return marked if len(marked.encode()) <= max_bytes else _head_by_bytes(marked, max_bytes)


def _head_by_bytes(text: str, budget: int) -> str:
    kept: list[str] = []
    used = 0
    for char in text:
        size = len(char.encode())
        if used + size > budget:
            break
        used += size
        kept.append(char)
    return "".join(kept)


def _tail_by_bytes(text: str, budget: int) -> str:
    chars = list(text)
    kept: list[str] = []
    used = 0
    for char in reversed(chars):
        size = len(char.encode())
        if used + size > budget:
            break
        used += size
        kept.append(char)
    return "".join(reversed(kept))


def redact_secrets(text: str, secrets: list[str] | None) -> str:
    """Replace known secrets, longest first; empty values are skipped."""
    for secret in sorted(set(secrets or ()), key=len, reverse=True):
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


def agent_tools(
    workspace: WorkspaceLike,
    *,
    allow: list[str] | None = None,
    deny: list[str] | None = None,
    max_bytes: int | None = None,
    secrets: list[str] | None = None,
) -> list[ToolDefinition]:
    """Bind the workspace tools to one workspace with safety shaping."""

    def shape(text: str) -> str:
        cut = truncate_text(text, max_bytes) if max_bytes is not None else text
        return redact_secrets(cut, secrets)

    def run_exec(args: dict[str, Any]) -> str:
        argv = args.get("argv")
        if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
            raise ValueError("'argv' must be an array of strings")
        check_command(argv, allow, deny)
        result = workspace.exec(
            argv,
            cwd=args.get("cwd") if isinstance(args.get("cwd"), str) else "/home",
            timeout_ms=_optional_int(args, "timeout_ms"),
        )
        return shape(
            f"exit_code={result.exit_code}\n"
            f"stdout:\n{result.stdout.decode('utf-8', 'replace')}\n"
            f"stderr:\n{result.stderr.decode('utf-8', 'replace')}"
        )

    def run_read(args: dict[str, Any]) -> str:
        return shape(workspace.files.read(_arg(args, "path", "string")).decode("utf-8", "replace"))

    def run_write(args: dict[str, Any]) -> str:
        workspace.files.write(_arg(args, "path", "string"), _arg(args, "content", "string").encode())
        return "written"

    def run_list(args: dict[str, Any]) -> Any:
        return workspace.files.list(_arg(args, "path", "string"), args.get("recursive") is True)

    def run_snapshot(args: dict[str, Any]) -> Any:
        return workspace.create_snapshot(_optional_str(args, "name"))

    def run_restore(args: dict[str, Any]) -> Any:
        return workspace.restore_snapshot(_arg(args, "snapshot", "string"))

    string = {"type": "string"}
    return [
        ToolDefinition(
            "exec",
            "Run a command in the workspace and return its captured output.",
            {
                "type": "object",
                "required": ["argv"],
                "properties": {
                    "argv": {"type": "array", "items": string},
                    "cwd": {**string, "default": "/home"},
                    "timeout_ms": {"type": "number"},
                },
            },
            run_exec,
        ),
        ToolDefinition(
            "read_file",
            "Read a file in the workspace as text.",
            {"type": "object", "required": ["path"], "properties": {"path": string}},
            run_read,
        ),
        ToolDefinition(
            "write_file",
            "Write text to a file in the workspace.",
            {
                "type": "object",
                "required": ["path", "content"],
                "properties": {"path": string, "content": string},
            },
            run_write,
        ),
        ToolDefinition(
            "list_files",
            "List files under a directory in the workspace.",
            {
                "type": "object",
                "required": ["path"],
                "properties": {"path": string, "recursive": {"type": "boolean", "default": False}},
            },
            run_list,
        ),
        ToolDefinition(
            "snapshot",
            "Create a workspace snapshot.",
            {"type": "object", "properties": {"name": string}},
            run_snapshot,
        ),
        ToolDefinition(
            "restore",
            "Restore a workspace snapshot.",
            {"type": "object", "required": ["snapshot"], "properties": {"snapshot": string}},
            run_restore,
        ),
    ]


def tool_named(tools: list[ToolDefinition], name: str) -> ToolDefinition:
    for tool in tools:
        if tool.name == name:
            return tool
    raise KeyError(f"unknown tool {name}")


def to_langchain_tools(
    tools: list[ToolDefinition],
    construct: Callable[..., Any],
) -> list[Any]:
    """Wrap each definition with LangChain's ``DynamicStructuredTool``.

    The constructor is injected (``to_langchain_tools(tools,
    DynamicStructuredTool)``) so importing this module never requires
    LangChain to be installed.
    """
    return [
        construct(
            name=tool.name,
            description=tool.description,
            args_schema=tool.input_schema,
            func=lambda args, run=tool.run: run(args),
        )
        for tool in tools
    ]
