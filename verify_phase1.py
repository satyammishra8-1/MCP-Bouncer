import asyncio
import sys
from pathlib import Path

from fastmcp import Client


ROOT = Path(__file__).parent
EXPECTED_TOOLS = {
    "servers/fs_server.py": {"read_file", "write_file", "delete_file"},
    "servers/web_server.py": {"fetch_page", "search_docs"},
    "servers/comms_server.py": {"send_email", "post_slack"},
}


async def verify_server(server: str, expected: set[str]) -> None:
    async with Client(ROOT / server) as client:
        tools = await client.list_tools()
        names = {tool.name for tool in tools}
        assert names == expected, f"{server}: expected {expected}, got {names}"

        if server.endswith("fs_server.py"):
            result = await client.call_tool("read_file", {"path": "public_notes.txt"})
            assert "Project Kickoff" in str(result)
        elif server.endswith("web_server.py"):
            result = await client.call_tool(
                "fetch_page", {"url": "https://safe.wiki/ai"}
            )
            assert "AI Agents" in str(result)
        else:
            result = await client.call_tool(
                "post_slack", {"channel": "#demo", "message": "Phase 1 verified"}
            )
            assert "queued successfully" in str(result)


async def main() -> None:
    for server, expected in EXPECTED_TOOLS.items():
        await verify_server(server, expected)
        print(f"PASS {server}")
    print("Phase 1 verification passed: all 7 tools registered and test calls succeeded.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        raise
