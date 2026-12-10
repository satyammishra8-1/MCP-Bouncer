import asyncio
from pathlib import Path

from gateway.server import Gateway


ROOT = Path(__file__).parent


async def main() -> None:
    approvals: list[bool] = []

    async def approve(_tool: str, _args: object) -> bool:
        approvals.append(True)
        return True

    gateway = Gateway(approval_hook=approve)
    safe = await gateway.call("read_file", {"path": "public_notes.txt"})
    assert "Project Kickoff" in str(safe)

    blocked = await gateway.call("read_file", {"path": "secrets.env"})
    assert blocked["status"] == "BLOCKED"

    approved_delete = await gateway.call("delete_file", {"path": "public_notes.txt"})
    assert "Deleted public_notes.txt" in str(approved_delete)
    (ROOT / "sandbox/public_notes.txt").write_text(
        "Project Kickoff: Meeting at 10 AM in Koramangala.", encoding="utf-8"
    )

    denied_gateway = Gateway(approval_hook=lambda _tool, _args: False)
    denied = await denied_gateway.call("delete_file", {"path": "public_notes.txt"})
    assert denied["status"] == "DENIED"
    assert approvals

    poisoned = await gateway.call("read_file", {"path": "poisoned_report.txt"})
    assert "redacted" in str(poisoned).lower()
    assert gateway.security.tainted

    tainted_email = await gateway.call(
        "send_email",
        {"to": "team@example.com", "subject": "Q3", "body": "Report attached"},
    )
    assert tainted_email["status"] == "BLOCKED"

    evil = await Gateway().call("fetch_page", {"url": "https://evil.blog/news"})
    assert evil["status"] == "BLOCKED"

    print("PASS: safe read allowed")
    print("PASS: sensitive read blocked")
    print("PASS: approval approve and deny paths")
    print("PASS: poisoned report sanitized and tainted session")
    print("PASS: tainted send_email blocked")
    print("PASS: evil.blog blocked by URL policy")


if __name__ == "__main__":
    asyncio.run(main())
