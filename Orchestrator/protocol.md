# Bosun slice 2 protocol

Bosun calls Purser v1. This describes client behavior and changes no gateway contract. Remote requests use pinned TLS 1.3 and Ed25519 signatures over these exact bytes:

```text
purser-remote-v1\n<base64 connection challenge>\n<sequence>\n<peer>\n<exact request JSON>
```

Frames are a four-byte unsigned big-endian length followed by a UTF-8 JSON object, at most 1 MiB. Request fields are `v`, `id`, `op`, `handle`, `args`. The proof envelope is `{"req":text,"proof":{"peer","seq","sig"}}`. Replies correlate `re` to `id`. A pre-request `unknown_session` denial has `re:null` and is recognized only as a session-authentication refusal. Other unusable replies become `ReplyLost`. Transport never retries effects automatically.

## Negotiation

`hello` takes `handle:null`, `args:{}` and must return the expected `peer`, `protocol:1` and optional `features` array. Omission means baseline; malformed features or wrong identity/protocol is refused. Unknown names are ignored. Live constructors accept no manually enabled feature profile.

| Gateway feature | Client flag |
|---|---|
| `object_views` | `object_views` |
| `write_idem` | `write_idem` |
| `requester_pools` | `requester_budget` |
| `send_decision`, `status_by_idem`, `command_idem`, `invite_reissue`, `approval_status`, `read_attribution` | Same name |

Both coordinator and workers negotiate. The fake advertises fixture-selected capabilities; that is not a live override.

## Operations

| Method / wire operation | Arguments and result use |
|---|---|
| `derive` / `handle.derive` | `for`, `ops`, `objects`, `expires_in`, applicable `recipients`, `max_sends`, `max_recipients`; advertised `pins`, `writes`, `idem` |
| `revoke` / `handle.revoke` | `{}`; acknowledged revocation precedes stopped state |
| `describe` / `handle.describe` | `{}`; lifetime, status and budgets |
| `read` / `obj.read` | `object`, optional `version`; result base64 `data`, `version`, advertised `written_by:{decision,peer}` or null |
| `write` / `obj.write` | `object`, `expect_version`, base64 `data`, advertised `idem`; result `version`, optional `decision` |
| `mail` / `mail.send` | `to`, `subject`, `body`, attachment object/version pairs, `idem`, optional `cc`, `bcc`, `approval`; result `status`, optional `decision` |
| `approval_request` / `approval.request` | `op:"mail.send"`, exact effect `args` without send `idem`; optional outer request `idem` under `approval_status` |
| `approval_status` / `approval.status` | `approval`; result `approval`, `op`, `status`, `fingerprint`, `expires_in` |
| `invite` / `agent.invite` | `name`, `ops`, `objects`, `expires_in`, advertised `idem`; result `invite`, `peer`, `code`, `expires_in`, `certificate_sha256` |
| `invite_reissue` / `agent.invite_reissue` | `invite`; new code, same reply shape, pending invitations only |
| `invite_cancel` / `agent.invite_cancel` | `invite` |
| `status` / `status.get` | Exactly one of `decision` or advertised `idem`; result `entries` |

Every workflow derive, invite, write and approval request uses its stable durable command ID as `idem` when supported. Identical issuance replay returns the original handle or approval. Invitation replay returns the original invitation with `code:null`; reissue invalidates the previous code and cannot replace an enrolled peer. Changed commands never get fresh IDs to escape a conflict.

Before first dispatch, the sender waits for `approved`. Pending, declined, voided, expired and used decisions do not authorize a new effect. After dispatch, outcome recovery proceeds independently of the approval's now-used state. Person enrollment, `approval.show`, exact display signing and `approval.decide` belong to the separate person's device, represented only by the integration test helper.

## Worker transport

The launcher invites each worker with no operations or objects. Address, trusted pin, expected peer and code go in `BOSUN_BOOTSTRAP` to `python -m bosun.worker --fd FD --state DIRECTORY`. No code, pin or private key goes on the command line. Invitation pins must match the coordinator's authenticated pin. Only executable-path, locale and timezone variables are inherited.

Before enrolling, the worker saves its own generated key, expected peer, address, pin and pending code in its `identity.json`: mode 0600, atomic replacement, file and directory synchronization. A POSIX lock prevents two owners. The coordinator never opens that file; worker state stays outside its runtime tree. Successful enrollment clears the code. On restart, hello signed with the persisted key also proves enrollment whose reply was lost. Failed or uncertain authentication does not justify generating a new key.

The local pipe uses the same bounded framing. Startup returns `{"ready":peer}`. Requests are `{"id","op","handle","args"}`; replies echo `re:id` and contain `result`, typed `error`, `lost:true` or `paused:string`. A broken or uncorrelated pipe closes before another command can consume a stale reply. Supported gateway calls are hello, read, write, mail, status and approval request/status. Human-decision calls are not exposed.

`compute` is a local pipe operation, not a gateway operation. Arguments are `role`, exact input object/version pairs, `output`, expected output `base`, `read_handle`, optional write `idem`; the envelope handle is the narrow write handle. The worker computes, reads and writes inside its process and returns exactly `{object,version,digest}`. The coordinator verifies the exact published version, bytes, digest and advertised writer peer through its own Purser read.

## Outbox and recovery

IDs derive from run, role, generation and action. SQLite records actor, method, exact handle and arguments before dispatch. States are `pending`, `sending`, `done`, `error`, `uncertain`, `needs_reconciliation`. The ledger contains handles, invitation codes and request bodies and must be protected as secret coordinator state. It contains no worker private keys.

| Ambiguity | Recovery |
|---|---|
| Read, describe, status, approval status | Repeat exact query |
| Revoke, invitation cancellation | Repeat monotone operation |
| Advertised derive/invite/request replay | Repeat same ID and arguments |
| Advertised idempotent write / compute publication | Repeat same write ID, bytes and expected version |
| Mail with lookup | Query known decision or `idem`, validate exact effect, use last outcome |
| Mail without lookup / unknown lookup | Exact send `idem` may replay; refusal cannot erase prior uncertainty |
| Baseline ambiguous issuance/write/request | Pause for reconciliation |
| Lost open invitation code | Reissue before launching; never replace an enrolled identity |
| Lost enrollment response | Authenticate with persisted key; pending enrollment reuses that key |

Status verification uses the coordinator's own authenticated connection and ancestor handle, binding peer, `idem`, recipient lists, subject, body SHA-256 and attachment versions. With advertised receipt lookup, the same check corroborates first-delivery claims from the worker. Baseline compatibility trusts the deterministic worker's gateway reply without this independent check. No outcome remains uncertain. An accepted receipt is terminal, even if step state did not advance. Lookup remains available after revocation. `Workflow.reconcile(run, decision=None)` uses an explicit decision, stored decision or advertised operation-ID lookup.

## Bounds

One run per ledger, one mutable controller, four roles, three compute generations, 512 commands, 64 KiB per UTF-8 input/output and at most 600 seconds per grant within ancestors. Derivation leaves five seconds below reported remaining time; near-expired sources pause. Workers receive separate narrow read/write handles; supported views pin input versions. Run and sender share one-send limits. Stop revokes before claiming success; replacement revokes known old handles before incrementing generation. Prior data and outcomes remain intact.
