# Koramangala Bouncer

## Run

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

Open http://127.0.0.1:8000.

## Architecture

`app.py` provides the FastAPI REST/WebSocket bridge and dashboard approval flow.
`gateway/server.py` proxies the seven upstream MCP tools through policy, taint,
sanitization, schema pinning, and audit logging. `static/index.html` is a
zero-build Tailwind/vanilla JavaScript console.

## External MCP clients

Run `python gateway/server.py` with stdio transport and configure Claude Desktop,
Cursor, or another MCP client to launch that command from this project directory.
The client then sees the unified, policy-protected gateway tools.
