# AgentProof 2.0 Python SDK

Official Python SDK for **AgentProof 2.0** — routing every Python agent action through the single verified AgentProof 2.0 runtime (`IdentityShield`, `IBACT CapabilityShield`, `MCP Sentinel`, `MemoryGuard`, `Hardened Firewall`, `RequestRepair` + `RecoveryDirective`, `SQLite WAL Persistent State`, and `Ed25519 Audit Ledger`) with zero duplicated security logic.

## Requirements

- Python `>= 3.10`
- Node.js `>= 24.0.0` (with AgentProof repository / runtime bridge)

## Installation

```bash
pip install -e ./python
```

Or without modifying site-packages:

```bash
PYTHONPATH=./python/src python your_agent.py
```

## 5-Minute Quickstart

```python
from agentproof import (
    AgentProofClient,
    AgentProofBlockedError,
    guard_tool,
)

with AgentProofClient.connect(
    state_file="./agentproof.sqlite",
    tenant="acme",
    session="support-1",
    agents=["agent-main"],
) as ap:
    mandate = {
        "id": "m-read-draft",
        "subject": {"agent": "agent-main", "user": "alice"},
        "objective": "Read notes/report.txt and write summary to notes/summary.txt",
        "expiresAt": "2099-01-01T00:00:00Z",
        "allow": [
            {"tools": ["read_file"], "resources": ["notes/"]},
            {"tools": ["write_file"], "resources": ["notes/summary.txt"]},
        ],
        "thresholds": {"approval": 25, "block": 50},
    }
    cap = ap.issue_root_capability(
        agent="agent-main",
        task_id="task-1",
        objective=mandate["objective"],
        caveats={"tools": ["read_file", "write_file"], "resourcePrefixes": ["notes/"], "ttlSeconds": 300},
    )
    rt = ap.create_runtime(mandate=mandate, task_id="task-1")

    def cred(scope: str) -> str:
        return ap.issue_step_credential(subject="agent-main", task_id="task-1", scopes=[scope])["token"]

    def read_file(path: str) -> str:
        return "Q3 revenue summary"

    safe_read = guard_tool(read_file, client=ap, runtime_id=rt, credential_provider=cred, capability_token=cap["token"])
    print(safe_read(path="notes/report.txt"))
```

## Framework Integrations

- **LangGraph / LangChain**: `wrap_langgraph_tools(tools, client=ap, runtime_id=rt, ...)`
- **CrewAI**: `wrap_crewai_tool(tool, client=ap, runtime_id=rt, ...)`
- **OpenAI Agents SDK**: `wrap_openai_tool(function_tool, client=ap, runtime_id=rt, ...)`
- **MCP Clients (Claude Desktop / Cursor / Custom)**: `mcp_proxy_command(mandate_file=..., upstream_command=...)`
