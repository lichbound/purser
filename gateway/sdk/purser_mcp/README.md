# purser_mcp: Purser as an MCP server

The short way to connect one is the portal's **Connect an agent**, which gives a string for `purser_agent.py connect`; it prints the line to add this server to your client. The rest of this page is how it works, and the long way.

An MCP server that is **one Purser agent** (D29). Any MCP client (Claude Code, Claude Desktop, other agent frameworks) gets ordinary tools. The authority behind them is a Purser grant: the documents, recipients, endpoints, sends and time a person allowed. The model never sees a handle, a key, or an API credential.

```bash
cd gateway/sdk
python3 -m purser_mcp --identity ~/.purser/mcp/agent.json --task notes
```

It speaks MCP's stdio transport (JSON-RPC 2.0, one message per line; protocol versions 2025-06-18, 2025-03-26 and 2024-11-05). Its only dependency is the SDK's: `cryptography`.

The CLI keeps private per-task authority/retry state beside the identity, named
`IDENTITY.access-TASKHASH.json` (or an explicit `--access-state PATH`). Keep this
file and its `.lock` file with the identity. One process owns a task state at a
time; closing/crashing releases the kernel lock. Never remove the lock file to
start a second writer, or delete state to retry uncertain work. Different tasks
have different content-derived operation IDs and state.

## Request, observe, adopt

An enrolled client can request authority without an active effect grant:

1. Call `request_access` with `person` and an explicit `scope`, for example
   `{"ops":["read"],"objects":["obj-notes"],"budget":0,"expires_in":3600}`.
   These are example bounds, not configured defaults. Service caps still apply.
   For GitHub, Stripe or Gemini, ask for typed `operations` (with `http` in `ops`) and,
   where money moves, `spend`; the tool's own description gives each one's limits and fields.
2. The person reviews/signs the exact scope on their own device. The model has no
   signing or credential-management tool.
3. Read `access_status` with the returned `request`. Pending, declined, expired,
   approved and issued-grant status are shown without a handle. Checking status
   never changes authority.
4. Call `adopt_access` with that request only after approval. It checks current
   status again, durably records selection and uses it for future operations.

An identical request returns the original request, including after expiry or
revocation. A deliberate renewal sets a new `repeat` and requires a fresh person
signature. No startup, reconnect or status poll renews or adopts automatically,
with one exception, the first access.

**The first access** (D36(5), step 66). An agent connected with the portal's string holds the
access its person picked. The server asks for it, and takes it up once that person has signed
exactly it and it is active, so the tools work without anyone being asked again. It does so only
while the task has adopted nothing, and never renews it: afterwards the steps above apply.
`purser_authority` shows it while it waits, or if it was declined or ran out.

**One program at a time.** A task's state has one writer. A second server for the same identity and task
still starts, but each call answers `in_use` and sends nothing until the first one ends. For two windows
at once, connect two agents.

Requests belong to this identity and task; another task cannot adopt them.

Before each mutation, its operation ID is durably bound to a handle. Identical
retries and `check_outcome` keep that authority after another grant is adopted.
Pending effect approvals retain their original handle too. Revocation never
falls back to another grant or releases a held effect. Even a refused attempt
keeps its binding: a deliberately new attempt after a *known refusal* uses a new
`repeat`; an uncertain/lost reply must keep its original ID.

For older stateless MCP clients, known completed/uncertain effects are looked up
under the initial authority before a new binding is made (skipped when that handle
has no effect operations, as for a zero-operation invitation). This is not recovery of
lost local intent: stop older clients and inspect outstanding work before moving
them. Keep existing task state after this upgrade. Enrollment reply recovery and
Bosun adoption remain separate requests (X02 and W05 in [STATUS](../../../STATUS.md)).

## Accounts (D30)

`http_request` and `send_mail` accept optional `account: "owner/label"`, also in
their `request_approval` arguments. `purser_authority` shows the task's named
accounts. Omitting selection keeps gateway resolution; exact tool arguments,
including account when supplied, remain part of the content-derived operation ID.
No account management or credential value is exposed to the model.

## Tools

| Tool | What it does |
|---|---|
| `purser_authority` | What this task may do: operations, documents, recipients, endpoints, typed operations and their limits, and the sends, reads, spend and time left |
| `read_document` | Read a document (text, or its size if binary) |
| `write_document` | Publish a new version, given the version read |
| `send_mail` | Mail Purser composes from the fields; outside the grant it needs an approval |
| `http_request` | Call an allowed endpoint; Purser adds the credential |
| `call_operation` | A typed operation (`github.*`, `stripe.invoice_item.create`, `gemini.generate`) from its named fields; Purser checks them against the grant's limits and builds the request |
| `request_approval` | Ask the person to approve one exact `send_mail`, `http_request` or `write_document` |
| `approval_status` | The person's decision, optionally waiting up to 120 s |
| `check_outcome` | What became of an effect, by its `operation_id` |
| `request_access` | Request exact finite scope from a named person; `repeat` explicitly starts another request |
| `access_status` | Observe a request and its grant status without adopting it |
| `adopt_access` | Explicitly select approved active authority for future work |

- **Refusals come back as tool results** (`isError`), with Purser's reason (`out_of_scope`, `budget_exhausted`, ...), so the model can read them and stop.
- **"uncertain" means maybe.** The allowance stays held, and the model is told not to redo it differently.

## Operation IDs come from content

Each effect's ID is a hash of the task name, the tool, and its exact arguments. **An identical call acts once.** A retry after a lost reply, or a model that repeats itself, gets the first result back. To do the same thing twice on purpose, the model sets `repeat: 1` (then 2, ...). Changing anything (a word of the body, a recipient) is a new effect, checked like any other.

## Connecting Claude Code to it (Windows, gateway in WSL)

1. **Enroll the client using a private invitation.** In signed mode, use the
   person's [zero-operation invitation flow](../../device/README.md#inviting-a-client-without-effect-authority).
   Redeem the code using the agent CLI and keep the resulting identity private:
   ```bash
   mkdir -p ~/.purser/mcp && chmod 700 ~/.purser/mcp
   python3 gateway/device/purser_agent.py --state ~/.purser/mcp/claude.json enroll --gateway 127.0.0.1:8753 --code CODE --fingerprint PIN
   ```
   Use a fresh identity path; do not overwrite an enrolled client's file. Code and
   pin come from the inviter, not a model-generated gateway URL. Initial enrollment
   is still the existing one-use exchange: a lost enrollment reply requires
   operator/person inspection, not blind key replacement (X02). Legacy interim
   services retain their old provisioning route until explicit cutover; signed
   services never reopen operator root issuance.
2. **Register the server with Claude Code** (from Windows; `wsl.exe` carries stdio through):
   ```bash
   claude mcp add purser -- wsl.exe -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/Purser/gateway/sdk && exec python3 -m purser_mcp --identity /home/mryan/.purser/mcp/claude.json --task notes"
   ```
3. Ask Claude to request the task's exact scope, wait for your signature and
   explicitly adopt it before reading/mailing. Documents and named accounts must
   already be provisioned; onboarding does not upload documents or configure
   credentials. Every effect is still checked and journaled. A recipient outside
   the grant uses the separate exact-effect approval flow.

## Tests

`tests/process/test_mcp.py` drives the server over stdio, as an MCP client does, against the real gateway. Outcomes are checked in the receiver's and the web service's own logs. The vulnerable controls are `random_operation_ids` (a retried call acts again) and `handles_in_output` (the agent's handle reaches the model).

`tests/test_client_access.py` and `tests/process/test_client_onboarding.py` cover
durable adoption, private output, exclusive/atomic state, session/task binding,
newer-state refusal, killed processes, revoked authority, older frontend effects
and held reservations. Access controls are named in
`purser_client.access.VULNERABILITIES`; the person's helper separately controls
`client_invite_authority` for its zero-operation invitation test.

Direct embeddings of the old `PurserMCP(client, task)` facade retain eight tools;
provide an `AccessSession` to enable onboarding and durable mutation bindings.
The CLI always provides one and exposes eleven tools.
