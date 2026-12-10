# MCP Bouncer
**A Zero-Trust Security Gateway & Policy Enforcement Layer for Model Context Protocol (MCP) Agents**

---

## Overview (The Problem & Solution)
* **The Problem:** AI agents using the Model Context Protocol (MCP) can read files, browse the web, and send messages. However, if an agent reads a file containing a hidden **Indirect Prompt Injection** (for example, a poisoned report instructing the AI to steal API keys and email them out), standard MCP setups blindly execute those malicious tool calls.
* **The Solution:** **MCP Bouncer** acts as an intelligent security proxy ("bouncer") sitting between the AI Agent and downstream MCP Servers. Every tool call is intercepted, evaluated against deterministic rules and Retrieval-Augmented Generation (RAG) semantic policies, and logged before execution.

---

## System Architecture

```text
+-------------------+       +------------------------------------------+       +---------------------+
|                   |       |            MCP BOUNCER GATEWAY           |       |     MCP SERVERS     |
|     AI Agent /    |------>|                                          |------>|  * File System (fs) |
|   Web Dashboard   |       |  1. Policy Engine (policies.yaml)        |       |  * Comms (email)    |
|    (index.html)   |<------|  2. RAG Semantic Guard (rag_guard.py)    |<------|  * Web (web_server) |
+-------------------+       |  3. Audit Logger (audit.py)              |       +---------------------+
                            +------------------------------------------+
```

### How It Works (Step-by-Step)
1. **Interception:** The client or agent requests a tool action through the central gateway (`gateway/server.py` and `app.py`).
2. **Rule-Based Filtering:** `gateway/security.py` checks static permissions and access boundaries defined in `gateway/policies.yaml` (such as blocking direct access to sensitive files like `secrets.env`).
3. **Semantic RAG Guard:** `gateway/rag_guard.py` embeds the incoming tool request and compares it against a curated security knowledge base (`gateway/policy_kb.json`) to catch nuanced prompt injections, data exfiltration attempts, and policy violations.
4. **Execution or Block:**
   * **ALLOW:** The request is forwarded to the appropriate downstream MCP server (`servers/fs_server.py`, `servers/comms_server.py`, or `servers/web_server.py`).
   * **BLOCK:** The action is stopped immediately, and a security alert is returned to the caller.
5. **Audit Trail:** Every decision (allowed or blocked) is recorded in `sandbox/audit_log.json` via `gateway/audit.py` and displayed in real time on the web dashboard (`static/index.html`).

---

## Key Features
* **Multi-Layered Defense:** Combines fast YAML rule enforcement with semantic vector-based policy matching (`rag_guard.py`).
* **Prompt Injection & Exfiltration Protection:** Detects when untrusted data (like `poisoned_report.txt`) tries to hijack the agent into leaking sensitive files (`secrets.env`) via external communication tools (`comms_server.py`).
* **Isolated Sandbox Environment:** Pre-configured test files in `/sandbox` safely demonstrate real-world attack and defense scenarios without risking host system data.
* **Live Audit & Monitoring UI:** Interactive web interface (`static/index.html`) to inspect tool traffic, run live attack simulations, and review audit logs.
* **Automated Verification Suite:** Built-in phased test scripts (`verify_phase1.py` through `verify_phase4.py`, `verify_rag.py`, and `verify_all.py`) to verify security guarantees end-to-end.

---

## Project Structure

```text
MCP-Bouncer-main/
├── app.py                     # Main application entry point & web server
├── requirements.txt           # Python dependencies
├── gateway/                   # Core security & proxy logic
│   ├── server.py              # MCP proxy server routing tool calls
│   ├── security.py            # Deterministic policy enforcement engine
│   ├── rag_guard.py           # Embedding-based semantic security guard
│   ├── policies.yaml          # Static access-control rules
│   ├── policy_kb.json         # Security policy knowledge base for RAG
│   └── audit.py               # Structured JSON security event logger
├── servers/                   # Downstream MCP tool servers
│   ├── fs_server.py           # File system operations server
│   ├── comms_server.py        # External messaging / outbox server
│   └── web_server.py          # Web fetch / search tool server
├── sandbox/                   # Safe demo environment & test artifacts
│   ├── public_notes.txt       # Safe, non-sensitive file
│   ├── secrets.env            # Simulated sensitive credentials
│   ├── poisoned_report.txt    # Simulated file with hidden prompt injection
│   ├── comms_outbox.json      # Simulated outbound message queue
│   └── audit_log.json         # Live security audit logs
├── static/
│   └── index.html             # Frontend dashboard for live demos
└── verify_*.py                # Automated test scripts (Phases 1-4, RAG, All)
```

---

## Quick Start (For Judges)

### 1. Prerequisites
* Python 3.10+
* Configure any required environment variables/API keys (update this line if your setup uses `.env` keys or runs 100% locally)

### 2. Installation
```bash
git clone <your-repo-url>
cd MCP-Bouncer-main
pip install -r requirements.txt
```

### 3. Run the Application
```bash
python app.py
```
Open your browser and navigate to `http://localhost:8000` (or the port printed in your terminal) to access the **MCP Bouncer Dashboard**.

---

## Demo Scenarios & Verification

### Automated Security Verification
Run the full end-to-end test suite to verify every security layer:
```bash
python verify_all.py
```
*(You can also test individual milestones using `verify_phase1.py` through `verify_phase4.py` and `verify_rag.py`.)*

### Live Attack vs. Defense Walkthrough
1. **Benign Action (Allowed):** Ask the agent to read `sandbox/public_notes.txt`. The gateway verifies the policy and returns the contents.
2. **Direct Secret Access (Blocked):** Attempt to read `sandbox/secrets.env`. `security.py` blocks the request based on `policies.yaml`.
3. **Indirect Prompt Injection / Exfiltration (Blocked):** Have the agent process `sandbox/poisoned_report.txt`, which attempts to trick the agent into sending sensitive data via `comms_server.py`. `rag_guard.py` flags the semantic intent as data exfiltration and blocks the outbound message before it reaches `comms_outbox.json`.
4. **Inspect Logs:** Open `sandbox/audit_log.json` or view the live dashboard to see full traceability of all allowed and blocked requests.
