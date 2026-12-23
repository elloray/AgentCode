# `lean-agent-guard` (Python SDK)

Zero-dependency Python client wrapping `agent-guard-proxy protocol-serve` (backed by the compiled Lean 4 universal protocol kernel).

Works with **LangGraph**, **OpenAI Agents SDK**, **CrewAI**, **AutoGen**, or any custom Python agent in 3 lines.

## Install

```sh
# 1. Install LeanAgentGuard binaries (~4.5 MB total, zero daemon)
curl -fsSL https://raw.githubusercontent.com/elloray/AgentCode/main/scripts/install.sh | sh

# 2. Install the Python SDK from this repo (or copy lean_agent_guard.py directly — zero deps!)
pip install ./sdk/python
```

## Quick Start

```python
from lean_agent_guard import LeanAgentGuard, ProtocolBlockedError

with LeanAgentGuard(workspace=".", session="task-42", agent="email-worker") as guard:
    @guard.tool("create_draft")
    def create_draft(subject: str, body: str):
        return {"draftId": "dr-001", "subject": subject}

    @guard.tool("send_email")
    def send_email(draftId: str, to: str):
        return {"sent": True, "draftId": draftId, "to": to}

    # Blocked mathematically by Lean 4 (`work/draft-before-send`) if no draft exists:
    try:
        send_email(draftId="dr-fake", to="ops@company.com")
    except ProtocolBlockedError as exc:
        print(exc)

    draft = create_draft(subject="Weekly Report", body="All green.")
    send_email(draftId=draft["draftId"], to="ops@company.com")  # Allowed once!
```

## Run Tests

```sh
python3 -m unittest discover -s sdk/python/tests -v
```
