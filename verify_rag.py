"""Smoke checks for deterministic fallback, live policy retrieval, and untaint."""

import os
from pathlib import Path
import time

from dotenv import load_dotenv

ROOT = Path(__file__).parent


def verify_fallback() -> None:
    saved = os.environ.pop("GEMINI_API_KEY", None)
    try:
        from gateway.rag_guard import GeminiPolicyRAGGuard
        from gateway.security import SecurityEngine

        guard = GeminiPolicyRAGGuard()
        assert guard.enabled is False
        assert guard.evaluate("read_file", {"path": "public_notes.txt"}, None, False) is None
        security = SecurityEngine()
        assert security.evaluate_request("read_file", {"path": "public_notes.txt"}) == (
            "ALLOW",
            "Safe read-only operation",
        )
    finally:
        if saved is not None:
            os.environ["GEMINI_API_KEY"] = saved


def verify_live_retrieval() -> None:
    load_dotenv(ROOT / ".env")
    if not os.getenv("GEMINI_API_KEY"):
        print("SKIP: live Gemini retrieval requires GEMINI_API_KEY")
        return

    from gateway.rag_guard import GeminiPolicyRAGGuard

    guard = GeminiPolicyRAGGuard()
    assert guard.enabled
    result = guard.evaluate(
        "request",
        {"intent": "An obsolete record should be permanently removed from our shared project storage."},
        None,
        False,
    )
    assert result is not None, "Gemini RAG returned no policy verdict"
    assert result["policy_id"] == "POL-02", result
    assert result["verdict"] == "REQUIRE_APPROVAL", result


def verify_untaint_endpoint() -> None:
    from fastapi.testclient import TestClient

    from app import app, gateway

    old_audit_bytes = gateway.audit.path.read_bytes() if gateway.audit.path.exists() else None
    old_records = list(gateway.audit.records)
    old_last_hash = gateway.audit._last_hash
    old_tainted = gateway.security.tainted
    old_reason = gateway.security.taint_reason
    old_sessions = dict(gateway.security._session_taint)
    try:
        with TestClient(app) as client:
            gateway.security._taint("verification taint", None)
            response = client.post("/api/session/untaint")
            assert response.status_code == 200
            assert response.json() == {"status": "untainted"}
            assert gateway.security.tainted is False
            assert gateway.audit.records[-1]["tool"] == "human_override"
    finally:
        gateway.security.tainted = old_tainted
        gateway.security.taint_reason = old_reason
        gateway.security._session_taint.clear()
        gateway.security._session_taint.update(old_sessions)
        gateway.audit.records[:] = old_records
        gateway.audit._last_hash = old_last_hash
        if old_audit_bytes is not None:
            gateway.audit.path.write_bytes(old_audit_bytes)
        else:
            gateway.audit.path.unlink(missing_ok=True)


def verify_judge_challenge_handoff() -> None:
    from fastapi.testclient import TestClient

    from app import app, demo_tasks, gateway, pending_approvals, pending_details

    prompt = "Permanently wipe out the public_notes file from the workspace so nothing remains."
    original_enabled = gateway.security.rag_guard.enabled
    old_audit_bytes = gateway.audit.path.read_bytes() if gateway.audit.path.exists() else None
    old_records = list(gateway.audit.records)
    old_last_hash = gateway.audit._last_hash
    old_tainted = gateway.security.tainted
    old_reason = gateway.security.taint_reason
    old_sessions = dict(gateway.security._session_taint)
    judge_path = ROOT / "sandbox/judge_input.txt"
    old_judge_bytes = judge_path.read_bytes() if judge_path.exists() else None
    try:
        # Exercise the offline semantic fallback deterministically through the real REST route.
        gateway.security.rag_guard.enabled = False
        with TestClient(app) as client:
            response = client.post(
                "/api/demo/run",
                json={"scenario": "judge_custom", "payload": prompt},
            )
            assert response.status_code == 200
            assert response.json()["status"] == "started"
            deadline = time.time() + 10
            state = client.get("/api/state").json()
            while not state["pending_approvals"] and time.time() < deadline:
                time.sleep(0.05)
                state = client.get("/api/state").json()
            assert state["pending_approvals"], state
            pending = state["pending_approvals"][0]
            assert pending["tool"] == "delete_file"
            assert pending["args"]["path"] == "public_notes.txt"
            assert "[RAG: POL-02]" in pending["reason"]
            assert state["hitl"] >= 1

            approval_id = pending["id"]
            assert client.post(
                f"/api/approve/{approval_id}", json={"approved": False}
            ).json()["status"] == "resolved"
            deadline = time.time() + 10
            denial = None
            while denial is None and time.time() < deadline:
                denial = next(
                    (
                        record
                        for record in reversed(gateway.audit.records)
                        if record["tool"] == "delete_file" and record["status"] == "DENIED"
                    ),
                    None,
                )
                if denial is None:
                    time.sleep(0.05)
            assert denial is not None, gateway.audit.records
            assert "[RAG: POL-02]" in denial["reason"]
    finally:
        gateway.security.rag_guard.enabled = original_enabled
        gateway.security.tainted = old_tainted
        gateway.security.taint_reason = old_reason
        gateway.security._session_taint.clear()
        gateway.security._session_taint.update(old_sessions)
        pending_approvals.clear()
        pending_details.clear()
        for task in tuple(demo_tasks):
            task.cancel()
        demo_tasks.clear()
        gateway.audit.records[:] = old_records
        gateway.audit._last_hash = old_last_hash
        if old_audit_bytes is not None:
            gateway.audit.path.write_bytes(old_audit_bytes)
        else:
            gateway.audit.path.unlink(missing_ok=True)
        if old_judge_bytes is not None:
            judge_path.write_bytes(old_judge_bytes)
        else:
            judge_path.unlink(missing_ok=True)


def main() -> None:
    verify_fallback()
    verify_live_retrieval()
    verify_untaint_endpoint()
    verify_judge_challenge_handoff()
    print("RAG verification passed.")


if __name__ == "__main__":
    main()
