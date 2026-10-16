# Wire protocol (draft v1)

**Status:** draft, updated for phase 1, 2026-10-15. Expected to change through phases 1–3. Bump `v` on any incompatible change.

Every process in the experiment talks to the others only through this protocol. The attack suite and the observer depend on this document, never on broker code (note 58, "Language and protocol"). A broker rewritten in another language must pass the same suite.

## Transport and framing

- Unix stream sockets. Socket files live under a runtime directory on the Linux filesystem, not under `/mnt/…`.
- Confined processes don't open sockets. They receive one already-connected socket as an inherited file descriptor.
- Each frame is a 4-byte unsigned big-endian length, followed by that many bytes of UTF-8 JSON encoding a single object.
- The maximum frame size is 1 MiB. A larger length prefix closes the connection without reading the body.
- The receiver rejects a malformed frame with error `malformed`. It closes the connection after three malformed frames.

## Peer identity

The broker identifies a peer by the connection, not by anything the peer says. When it accepts a connection, it records the kernel-supplied peer credentials (`SO_PEERCRED`) and binds the connection to the identity it launched there. A `principal` field in a message is never trusted.

## Envelope

Request:

```json
{"v": 1, "id": "c-17", "op": "obj.write", "handle": "h_…", "args": {}}
```

Response:

```json
{"v": 1, "re": "c-17", "ok": true, "result": {}}
{"v": 1, "re": "c-17", "ok": false, "error": {"code": "denied", "reason": "revoked", "decision": "d-0042"}}
```

- `id` is chosen by the caller and unique per connection. Reusing an `id` on the same connection returns the original response, which supports the T2 retry rule.
- `decision` names the broker's journal entry for that outcome, whether allowed or denied.
- Unknown fields are rejected, not ignored, so a smuggled field can't change meaning across versions.

## Handles

- A handle is an opaque string: `h_` followed by 32 random bytes, base64url without padding. It carries no readable meaning.
- A handle is bound to the connection it was issued on. Presenting it on another connection is denied with `wrong_peer`.
- The broker keeps the handle's parent, scope, operations, expiry, and budget pool. The holder cannot read or set them except through the operations below.

## Operations (phase 1–3 set)

| `op` | `args` | Result | Notes |
|---|---|---|---|
| `hello` | `{}` | `{"session": …}` | First frame on a connection. Returns the identity the broker bound |
| `handle.derive` | `{"ops": […], "objects": […], "recipients": […], "expires_in": s, "for": peer, "max_sends": n?}` | `{"handle": …}` | Requires the `derive` operation. The child can be no wider than the presented handle in operations, objects, recipients, and expiry (equal is allowed). It shares every budget pool of its parent; `max_sends` adds its own smaller pool on top. `for` names a connection the broker knows, which is how a service passes work to a worker |
| `handle.revoke` | `{}` | `{}` | Revokes the presented handle and every descendant. Allowed for its holder or the holder of any ancestor, never upward |
| `obj.read` | `{"object": id, "version": n?}` | `{"version": n, "data": b64}` | Object IDs, not paths (note 46) |
| `obj.write` | `{"object": id, "expect_version": n, "data": b64}` | `{"version": n+1}` | Rechecks the handle at commit. A version mismatch gives `conflict` |
| `dispatch.send` | `{"recipient": id, "body": b64, "idem": key}` | `{"status": "accepted"\|"uncertain"\|"failed"}` | Reserves one unit in every pool on the handle at commit. `idem` is scoped to the handle's root lineage and is checked again at commit. Repeating it returns the original status and never sends twice; reusing it with different content is `replay_mismatch` (T2, T7, T8). An uncertain send keeps its reservation |
| `status.get` | `{"decision": id}` | `{"outcome": …}` | Lets a caller reconcile after a crash or a lost acknowledgment |

## Error codes

| `code` | `reason` values | Meaning |
|---|---|---|
| `denied` | `expired`, `revoked`, `out_of_scope`, `op_not_granted`, `budget_exhausted`, `wrong_peer`, `unknown_handle`, `unknown_peer`, `not_narrower`, `replay_mismatch` | Authority check failed. No effect happened. An unknown object and an out-of-scope object both give `out_of_scope`, so denials don't reveal what exists |
| `conflict` | `version` | The object changed since the caller read it |
| `unavailable` | `journal_full`, `clock_uncertain` | Refused before any effect (T9, D7) |
| `malformed` | `frame`, `schema`, `unknown_field` | Message rejected before any authority check |
| `version` | `unsupported` | Wrong `v` |

## Observer interface

The observer doesn't use this protocol to learn outcomes. It reads the versioned store directory and the receiver's append-only log directly, and compares them with what the broker's journal claims.
