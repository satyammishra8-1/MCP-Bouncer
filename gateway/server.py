import inspect
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from fastmcp import Client, FastMCP

from gateway.audit import AuditLogger
from gateway.security import SecurityEngine


ROOT = Path(__file__).parent.parent
UPSTREAMS = {
    "fs": ROOT / "servers/fs_server.py",
    "web": ROOT / "servers/web_server.py",
    "comms": ROOT / "servers/comms_server.py",
}
TOOL_UPSTREAM = {
    "read_file": "fs",
    "write_file": "fs",
    "delete_file": "fs",
    "fetch_page": "web",
    "search_docs": "web",
    "send_email": "comms",
    "post_slack": "comms",
}
ApprovalHook = Callable[[str, Mapping[str, object]], bool | Awaitable[bool]]


class Gateway:
    def __init__(
        self,
        approval_hook: ApprovalHook | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.security = SecurityEngine()
        self.audit = audit or AuditLogger(ROOT / "sandbox/audit_log.json")
        self.approval_hook = approval_hook or (lambda _tool, _args: True)
        self._initialized = False
        self._tools: dict[str, Any] = {}

    async def _initialize(self) -> None:
        if self._initialized:
            return
        for path in UPSTREAMS.values():
            async with Client(path) as client:
                for tool in await client.list_tools():
                    name = tool.name
                    schema = getattr(tool, "inputSchema", None)
                    if schema is None:
                        schema = getattr(tool, "input_schema", {})
                    description = getattr(tool, "description", "")
                    self._tools[name] = (description, schema)
                    valid, reason = self.security.verify_schema(name, description, schema)
                    if not valid:
                        raise RuntimeError(reason)
        self._initialized = True

    async def call(self, tool_name: str, args: dict[str, object]) -> object:
        await self._initialize()
        if tool_name not in TOOL_UPSTREAM:
            raise ValueError(f"Unknown gateway tool: {tool_name}")
        description, schema = self._tools[tool_name]
        valid, reason = self.security.verify_schema(tool_name, description, schema)
        if not valid:
            await self.audit.log(
                tool_name, args, "BLOCK", reason, self.security.tainted, "BLOCKED"
            )
            return {"status": "BLOCKED", "reason": reason}
        decision, reason = self.security.evaluate_request(tool_name, args)
        if decision == "BLOCK":
            await self.audit.log(
                tool_name, args, decision, reason, self.security.tainted, "BLOCKED"
            )
            return {"status": "BLOCKED", "reason": reason}
        if decision == "ASK_HUMAN":
            approved = self.approval_hook(tool_name, args)
            if inspect.isawaitable(approved):
                approved = await approved
            if not approved:
                await self.audit.log(
                    tool_name, args, decision, "Human approval denied",
                    self.security.tainted, "DENIED"
                )
                return {"status": "DENIED", "reason": "Human approval denied"}
        try:
            async with Client(UPSTREAMS[TOOL_UPSTREAM[tool_name]]) as client:
                result = await client.call_tool(tool_name, args)
            raw = self._result_text(result)
            output = self.security.inspect_output(tool_name, raw)
            status = (
                "INJECTION_BLOCKED"
                if output.startswith("[SAFE]")
                else "SUCCESS"
            )
            await self.audit.log(
                tool_name, args, decision, reason, self.security.tainted, status
            )
            return output
        except Exception as error:
            await self.audit.log(
                tool_name, args, decision, str(error), self.security.tainted, "ERROR"
            )
            raise

    @staticmethod
    def _result_text(result: object) -> str:
        content = getattr(result, "content", None)
        if content:
            return "\n".join(
                str(getattr(item, "text", item)) for item in content
            )
        return str(result)

    def set_approval_hook(self, hook: ApprovalHook) -> None:
        self.approval_hook = hook


gateway = Gateway()
mcp = FastMCP("Koramangala Bouncer")


@mcp.tool()
async def read_file(path: str) -> object:
    return await gateway.call("read_file", {"path": path})


@mcp.tool()
async def write_file(path: str, content: str) -> object:
    return await gateway.call("write_file", {"path": path, "content": content})


@mcp.tool()
async def delete_file(path: str) -> object:
    return await gateway.call("delete_file", {"path": path})


@mcp.tool()
async def fetch_page(url: str) -> object:
    return await gateway.call("fetch_page", {"url": url})


@mcp.tool()
async def search_docs(query: str) -> object:
    return await gateway.call("search_docs", {"query": query})


@mcp.tool()
async def send_email(to: str, subject: str, body: str) -> object:
    return await gateway.call(
        "send_email", {"to": to, "subject": subject, "body": body}
    )


@mcp.tool()
async def post_slack(channel: str, message: str) -> object:
    return await gateway.call(
        "post_slack", {"channel": channel, "message": message}
    )


if __name__ == "__main__":
    mcp.run()
