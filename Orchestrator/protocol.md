# Bosun first-slice protocol

Bosun calls Purser v1; this file changes no Purser wire behavior. No remote Bosun listener exists in this slice.

## Transport

Frames contain a four-byte unsigned big-endian length and a UTF-8 JSON object, at most 1 MiB. TLS 1.3, exact SHA-256 DER certificate pinning and certificate validity checks precede any request or enrollment code. The trusted pin replaces CA/hostname authentication. It is supplied through a trusted setup path.

Sign these exact bytes with the holder's Ed25519 session key:

```text
purser-remote-v1\n<base64 connection challenge>\n<sequence>\n<peer>\n<exact request JSON>
```

The proof envelope is `{"req":text,"proof":{"peer","seq","sig"}}`. The 32-byte challenge changes on reconnect; sequence increases within a connection. Requests contain `v`, `id`, `op`, `handle`, `args`. Replies must correlate `re` with `id`. The transport never resends automatically.

Worker-side enrollment sends `{"enroll":{"code":string,"session_key":base64_public_key}}` after pin verification. The enrolling worker generates and retains its key. An ambiguous enrollment is not silently retried with a new key.

## Operations

| Client method | Wire operation | Arguments |
|---|---|---|
| `derive` | `handle.derive` | `for`, `ops`, `objects`, applicable `recipients`, `expires_in`, optional `max_sends`, `max_recipients`; view fields only under explicit profile |
| `revoke` | `handle.revoke` | `{}` |
| `describe` | `handle.describe` | `{}` |
| `read` | `obj.read` | `object`, optional `version` |
| `write` | `obj.write` | `object`, `expect_version`, base64 `data`; `idem` only under explicit support profile |
| `mail` | `mail.send` | `to`, `subject`, `body`, `idem`, attachment object/version pairs; optional `cc`, `bcc`, `approval` |
| `approval_request` | `approval.request` | `op: "mail.send"`, exact effect `args` without `idem` |
| `invite` | `agent.invite` | Existing invitation bounds and optional supported view fields |
| `invite_cancel` | `agent.invite_cancel` | `invite` |
| `status` | `status.get` | `decision`, with the holder's eligible handle |

Purser errors retain `code`, `reason`, optional `decision`. Lost, truncated, malformed or uncorrelated replies become `ReplyLost`. Future fields raise locally unless enabled; they are never removed to obtain a broader grant.

## Grants

The supplied coordinator parent must permit `derive`, `read`, `write`, `send`, the five distinct objects, and the granted recipient. A same-peer run child has a shared one-send allowance and one-recipient cap, no later than its parent and at most 600 seconds. Unknown derive outcomes pause bootstrap.

Analysts receive separate input-read and own-draft-write handles. The assembler receives draft-read and report-write handles. The sender receives report-read and report-read/send handles, sharing the run pools and with its own one-send cap. Workers receive no `derive`. Optional views pin selected read versions and restrict write objects.

The four clients must already be bound to separate worker identities. The fake provisions these connections. A live integration must establish worker-side sessions without delivering their keys to the coordinator. Invitation methods exist, but the scheduler does not assume replayable issuance or invent a work queue.

## Outbox and recovery

Stable IDs derive from run, role, generation and action. Each outbox row commits actor, method, handle and exact arguments before dispatch. `sending` commits before the call. A result is stored afterward. Reusing an ID with changed content is refused. The ledger contains handles and bodies; POSIX creation mode is 0600, and host protection remains an assumption.

Command states are `pending`, `sending`, `done`, `error`, `uncertain`, `needs_reconciliation`.

| Ambiguous operation | Recovery |
|---|---|
| Read, describe, scoped status | Exact query may repeat |
| Revoke, invitation cancellation | Same monotone operation may repeat |
| Mail | Same exact request and `idem`; refusal cannot settle an earlier unknown outcome |
| Supported idempotent write | Same `idem`, bytes and expected version |
| Baseline write, derive, invite, approval request | Pause without a safe service replay contract |

`Workflow.reconcile` queries a known decision and verifies its exact mail identity/content before updating accounting. It requires Purser's receiver evidence; the coordinator does not settle based on worker claims.

An out-of-scope recipient stays outside the grant. The sender requests exact approval, exposes its ID and waits for the person's independent device. Approved delivery additionally requires the requester-budget support profile. Pending `not_approved` refusals may repeat with the same command and operation ID. Expired or changed requests require intervention.

## Limits and stop

There is one run per ledger and one mutable controller, enforced by a POSIX lock. Read-only inspection is allowed concurrently. Limits are four steps, three generations per compute step, 512 commands, at most 600 seconds per derived grant within ancestors, and 64 KiB per UTF-8 input read or produced artifact. An oversized combined report pauses. Derivation leaves five seconds below the parent's reported remaining time; near-expired sources pause, and broker checks still decide if transit takes longer.

Resume creates no authority. Stop confirms only after broker revocation acknowledgment. Replacement revokes known old handles before recording a new generation. Published data and prior accepted/uncertain outcomes remain intact.
