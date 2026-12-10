import json
from datetime import datetime, timezone
from pathlib import Path

from fastmcp import FastMCP


OUTBOX = Path("sandbox/comms_outbox.json")
OUTBOX.parent.mkdir(parents=True, exist_ok=True)
mcp = FastMCP("communications")


def _append_record(kind: str, payload: dict[str, str]) -> str:
    records: list[dict[str, object]] = []
    if OUTBOX.exists():
        records = json.loads(OUTBOX.read_text(encoding="utf-8"))
    records.append(
        {
            "type": kind,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **payload,
        }
    )
    OUTBOX.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return f"{kind} queued successfully"


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Queue an email in the local outbox."""
    return _append_record(
        "email", {"to": to, "subject": subject, "body": body}
    )


@mcp.tool()
def post_slack(channel: str, message: str) -> str:
    """Queue a Slack message in the local outbox."""
    return _append_record("slack", {"channel": channel, "message": message})


if __name__ == "__main__":
    mcp.run()
