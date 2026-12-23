# purser_client: the agent-side SDK

A small Python library for agents that act through Purser (D27). It speaks only the [wire protocol](../protocol.md), depends only on `cryptography`, and never imports the gateway's code.

```python
from purser_client import Client, Identity, enroll, stable_id

identity = enroll("192.168.1.20:8743", code=CODE, fingerprint=FINGERPRINT)
identity.save("agent.json")  # owner-only; the private key never leaves this machine

with Client.remote(Identity.load("agent.json")) as purser:
    receipt = purser.read("obj-receipt")
    filed = purser.http("POST", "https://expenses.example/v1/expenses",
                        body=b'{"amount": "42.50 EUR"}', idem=stable_id("expense", "trip-7", "file"))
    if filed.uncertain:
        ...  # held: rerun later with the same ID; it never files twice
    elif not filed.succeeded:
        ...  # delivered, but the service said no (filed.response.service)
```

## Account selection (D30)

`client.http(..., account="matt/api")` and `client.mail(..., account="matt/icloud-mail")`
select an account without exposing its credential. Omit `account` for gateway
resolution: a single matching named account, then an eligible service account.
Person accounts must be named in the grant and rooted in their owner. New grants
can narrow `accounts` through `derive(..., accounts=[...])`; omission inherits.
Explicit account calls require the gateway's `accounts` feature. Resolved accounts
are bound to approval displays, fingerprints and stored decisions. Keep the same
operation ID on retry; selecting a different account with that ID is a mismatch.

## The rules it keeps

- **Effects return an `Outcome`:** `accepted`, `failed`, `uncertain`, or `cancelled`. `uncertain` is a value, not an error: the effect may have happened, and its allowance stays held. For HTTP, `accepted` means delivered, and `succeeded` also needs the service's 2xx.
- **Refusals are exceptions:** `Denied`, `Conflict`, `Unavailable`, `Malformed`, each with the gateway's `reason`. Nothing happened.
- **A lost reply is `ReplyLost`**, carrying the operation and its ID. Repeat it with the same ID (`client.resume(...)`), or look it up (`client.outcome_of(idem)`). A request that never left (connecting failed) is `NotSent`.
- **Nothing is resent behind your back.** The connection reopens for the next request, never for the one in flight.
- **Operation IDs are required** on every effect, write, derive, and approval request, and the SDK never invents one. `stable_id("expense", run, "file")` builds the same ID from the same names on every run, so a rerun after a crash repeats instead of redoing.
- **The gateway's certificate is pinned** by its SHA-256, and checked before any request, key, or invitation code is sent.
- **Features come from `hello`.** An operation the gateway doesn't advertise is refused locally (`Unsupported`).

## What it covers

| Area | Methods |
|---|---|
| Connecting | `connect` (the portal's string: enrolls and asks for the picked access; safe to run again), `enroll` (with a saved `new_key()`, a lost reply can be asked for again), `Identity.save`/`load`, `Client.remote`, `Client.local` (an inherited socket), `hello`, `peer`, `features` |
| Authority | `describe`, `derive`, `revoke`, `tree`, `effects` |
| Documents | `read` (a `Document`), `write` |
| Effects | `mail`, `http`, `send` |
| Approvals | `request_approval`, `approval_status`, `wait_for_approval` |
| Recovery | `status`, `outcome_of`, `resume` |
| Anything else | `call(op, handle, **args)`, the raw request |

A person's own operations (deciding approvals, devices) aren't here: they need the person's key and the exact text shown, and stay with [the device helper](../device/README.md).

## Examples and users

- [`examples/expense_filer.py`](examples/expense_filer.py): one agent with no orchestrator. It reads a receipt, derives a narrower handle for itself, files through the HTTP tool, and asks the person's approval to mail a summary. Killed mid-effect and rerun, it files once and mails once.
- [`../device/purser_agent.py`](../device/purser_agent.py): the remote agent CLI.
- [`../harness/remote_client.py`](../harness/remote_client.py): the lab's remote client and attack tool, which uses the SDK's framing and signing.

Bosun keeps its own client for now (D27).

## Requesting new authority (D28)

In a service advertising `root_requests`, an enrolled client can call
`client.request_root("matt", scope, idem="report:authority")` without presenting
an existing handle. The gateway's person device displays and signs the exact
scope. Poll `client.root_status(request_id)`; only that same enrolled client can
retrieve its issued handle. The SDK does not replace `client.handle` or persist
it automatically. The caller explicitly adopts it after approval.

`scope` requires `ops`, `expires_in` and a finite integer `budget`; optional
`objects`, `writes`, `pins`, `recipients`, `max_recipients`, `endpoints`, `accounts`
have the usual grant meanings. The budget is one shared external-effect pool,
bounded by each requested kind's configured cap. Reads/document writes do not
spend it. Renewal requires another request and another person signature. Repeating
an ID returns the original request, including after expiry/revocation.

## Durable task adoption (step 39)

`AccessSession` adds explicit adoption and durable retry bindings without changing
the raw `Client` methods above. The caller still supplies every operation ID:

```python
from purser_client import AccessSession, Client, Identity

identity = Identity.load("agent.json")
with Client.remote(identity) as client:
    with AccessSession(client, identity, "task-access.json", "weekly-report") as access:
        requested = access.request("matt", scope, idem="weekly:authority:1")
        observed = access.status(requested["request"])  # read-only, never adopts
        # After the person signs on their device:
        access.adopt(requested["request"])
        operation_id = "weekly:run-42:file"
        handle = access.bind(operation_id, "http.send")  # durable before wire
        result = client.http("POST", endpoint, body=payload, idem=operation_id, handle=handle)
```

State schema 1 is private, atomically replaced and synced; unknown versions and
identity/gateway/task mismatches are refused. The process holds an exclusive
kernel lock on a sibling `.lock` file. Keep state and lock with the identity;
never discard them to retry unfinished work. A persisted adoption is restored
after restart; observing a newly approved request never selects it automatically.
Expired/revoked grants are refused by the gateway without fallback or renewal.

`bind` keeps the original handle on retry, even after another root is adopted.
`access.outcome(idem)` finds outcomes under saved authority. `remember_approval`
and `approval_handle` preserve an exact-effect approval's original requester
context. MCP wires these methods together; a standalone SDK caller must use the
returned handle explicitly for every corresponding mutation/retry. The SDK never
intercepts raw `Client` calls or invents IDs.

Before an unseen ID is bound to fresh authority, the session looks for recorded
effects under prior handles, including the initial pre-state client grant. This
protects known older effects; it cannot reconstruct unrecorded intent from the
stateless frontend or a lost state file. Stop old clients and inspect unfinished
work before moving them. History grows with task operations/adoptions; there is
no pruning/export/backup workflow in this step. POSIX locking/fsync were tested
in WSL; native Windows uses stdlib locking and has not been exercised here.

## The MCP server

[`purser_mcp`](purser_mcp/README.md) is one Purser agent as an MCP server (D29), built on this SDK: any MCP client (Claude Code, Claude Desktop) acts through Purser with ordinary tool calls.

## Tests

`tests/test_sdk_units.py` (no gateway) and `tests/process/test_sdk.py` (the real gateway process, over TLS). The SDK's vulnerable controls are in `purser_client.client.VULNERABILITIES`, for tests only: `unpinned`, `random_ids`, `accepted_is_success`, and `unchecked_features`.
