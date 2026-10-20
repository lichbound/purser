# purser_mcp: Purser as an MCP server

An MCP server that is **one Purser agent** (D29). Any MCP client (Claude Code, Claude Desktop, other agent frameworks) gets ordinary tools. The authority behind them is a Purser grant: the documents, recipients, endpoints, sends and time a person allowed. The model never sees a handle, a key, or an API credential.

```bash
cd gateway/sdk
python3 -m purser_mcp --identity ~/.purser/mcp/agent.json --task notes
```

It speaks MCP's stdio transport (JSON-RPC 2.0, one message per line; protocol versions 2025-06-18, 2025-03-26 and 2024-11-05). Its only dependency is the SDK's: `cryptography`.

## Accounts (D30)

`http_request` and `send_mail` accept optional `account: "owner/label"`, also in
their `request_approval` arguments. `purser_authority` shows the task's named
accounts. Omitting selection keeps gateway resolution; exact tool arguments,
including account when supplied, remain part of the content-derived operation ID.
No account management or credential value is exposed to the model.

## Tools

| Tool | What it does |
|---|---|
| `purser_authority` | What this task may do: operations, documents, recipients, endpoints, sends left, time left |
| `read_document` | Read a document (text, or its size if binary) |
| `write_document` | Publish a new version, given the version read |
| `send_mail` | Mail Purser composes from the fields; outside the grant it needs an approval |
| `http_request` | Call an allowed endpoint; Purser adds the credential |
| `request_approval` | Ask the person to approve one exact `send_mail`, `http_request` or `write_document` |
| `approval_status` | The person's decision, optionally waiting up to 120 s |
| `check_outcome` | What became of an effect, by its `operation_id` |

- **Refusals come back as tool results** (`isError`), with Purser's reason (`out_of_scope`, `budget_exhausted`, ...), so the model can read them and stop.
- **"uncertain" means maybe.** The allowance stays held, and the model is told not to redo it differently.

## Operation IDs come from content

Each effect's ID is a hash of the task name, the tool, and its exact arguments. **An identical call acts once.** A retry after a lost reply, or a model that repeats itself, gets the first result back. To do the same thing twice on purpose, the model sets `repeat: 1` (then 2, ...). Changing anything (a word of the body, a recipient) is a new effect, checked like any other.

## Connecting Claude Code to it (Windows, gateway in WSL)

1. **Give the agent a grant and an identity.** Until person-signed grants arrive (D28, phase 4), the operator issues an interim root and invites the agent:
   ```bash
   purser-admin doc add obj-notes ~/notes.txt
   purser-admin root issue --holder matt --ops read,send,derive --objects obj-notes --recipients you@example.com --expires-in 86400 --pool claude=5
   purser-admin root invite GRANT --name claude-notes --ops read,send --objects obj-notes --recipients you@example.com --expires-in 86400
   mkdir -p ~/.purser/mcp && chmod 700 ~/.purser/mcp
   python3 gateway/device/purser_agent.py --state ~/.purser/mcp/claude.json enroll --gateway 127.0.0.1:8753 --code CODE --fingerprint PIN
   ```
2. **Register the server with Claude Code** (from Windows; `wsl.exe` carries stdio through):
   ```bash
   claude mcp add purser -- wsl.exe -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/fourth-os/gateway/sdk && exec python3 -m purser_mcp --identity /home/mryan/.purser/mcp/claude.json --task notes"
   ```
3. Ask Claude to read `obj-notes` and mail you a summary. Every call goes through the service and shows in its journal (`journalctl --user -u purser -f`). A recipient outside the grant waits for your approval on your device.

## Tests

`tests/process/test_mcp.py` drives the server over stdio, as an MCP client does, against the real gateway. Outcomes are checked in the receiver's and the web service's own logs. The vulnerable controls are `random_operation_ids` (a retried call acts again) and `handles_in_output` (the agent's handle reaches the model).
