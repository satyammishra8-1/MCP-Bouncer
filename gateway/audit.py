import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable


AuditListener = Callable[[dict[str, Any]], Awaitable[None]]


class AuditLogger:
    def __init__(self, path: Path = Path("sandbox/audit_log.json")) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.records: list[dict[str, Any]] = []
        if self.path.exists():
            self.records = json.loads(self.path.read_text(encoding="utf-8"))
        self.listeners: list[AuditListener] = []

    def add_listener(self, listener: AuditListener) -> None:
        self.listeners.append(listener)

    async def log(
        self,
        tool: str,
        args: dict[str, object],
        decision: str,
        reason: str,
        tainted: bool,
        status: str,
    ) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "args": args,
            "decision": decision,
            "reason": reason,
            "tainted": tainted,
            "status": status,
        }
        self.records.append(record)
        self.path.write_text(
            json.dumps(self.records, indent=2) + "\n", encoding="utf-8"
        )
        for listener in self.listeners:
            await listener(record)

    def clear(self) -> None:
        self.records.clear()
        self.path.write_text("[]\n", encoding="utf-8")
