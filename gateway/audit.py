import json
import asyncio
import hashlib
import threading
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
        self._thread_lock = threading.RLock()
        self._async_lock = asyncio.Lock()
        previous_hash = ""
        for record in self.records:
            previous_hash = str(record.get("entry_hash", previous_hash))
        self._last_hash = previous_hash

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
        async with self._async_lock:
            with self._thread_lock:
                digest_input = json.dumps(record, sort_keys=True, separators=(",", ":")) + self._last_hash
                record["entry_hash"] = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
                self._last_hash = record["entry_hash"]
                self.records.append(record)
                self.path.write_text(json.dumps(self.records, indent=2) + "\n", encoding="utf-8")
        for listener in self.listeners:
            await listener(record)

    def clear(self) -> None:
        with self._thread_lock:
            self.records.clear()
            self._last_hash = ""
            self.path.write_text("[]\n", encoding="utf-8")
