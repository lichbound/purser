# Wire protocol (draft v1)

**Status:** draft, updated for phase 2, 2026-10-15. Expected to change through phases 1–3. Bump `v` on any incompatible change.

Every process in the experiment talks to the others only through this protocol. The attack suite and the observer depend on this document, never on broker code (note 58, "Language and protocol"). A broker rewritten in another language must pass the same suite.

## Transport and framing

- Unix stream sockets. Socket files live under a runtime directory on the Linux filesystem, not under `/mnt/…`.
- Confined processes don't open sockets. They receive one already-connected socket as an inherited file descriptor.
- Each frame is a 4-byte unsigned big-endian length, followed by that many bytes of UTF-8 JSON encoding a single object.
- The maximum frame size is 1 MiB. A larger length prefix closes the connection without reading the body.
- The receiver rejects a malformed frame with error `malformed`. It closes the connection after three malformed frames.

## Peer identity

The broker identifies a peer by its connection, never by anything the peer says. The harness creates a socket pair for each peer and passes one end to the broker over the control channel with the peer's name (`peer.attach`). Every frame on that connection is from that name. A frame can't claim a different identity: the envelope has no field for one, and unknown fields are rejected.

A deployment outside the test lab would bind identity the same way, with whatever launches the confined process acting as the harness. It would not rely on credentials a peer presents about itself.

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

## Request handling

- The envelope may contain only `v`, `id`, `op`, `handle`, and `args`. Each operation's `args` have a fixed set of required and optional keys. Anything else is `malformed`/`unknown_field`, so a frame can't carry a claimed identity.
- A peer that stalls mid-frame for more than 2 seconds is disconnected.
- After three malformed frames, the connection is closed.
- `data` and `body` are standard base64. Invalid base64 is `malformed`/`schema`, and nothing is written.

## Control channel (harness to broker)

The broker is started with an inherited control socket (`--control-fd`) and the options `--root DIR`, `--vulns a,b`, and `--ack-timeout SECONDS`. The control channel is trusted test infrastructure. It stands in for the owner, the clock, and the test's ability to pause the broker.

Requests are `{"id", "op", "args"}`; replies are `{"re", "ok", "result" | "error"}`. Events are `{"event": "paused", "point", "peer", "target"}` and can arrive between replies.

| `op` | `args` | Effect |
|---|---|---|
| `peer.attach` | `{"peer": name}` | Then one byte carrying a socket via `SCM_RIGHTS`. That socket's frames are from `name`, permanently |
| `receiver.attach` | `{}` | Then one byte carrying the receiver's socket |
| `store.create` | `{"object", "data", "name"?}` | Fixture object, version 1 |
| `store.bind_name` | `{"name", "object"}` | Rebind a name, as when a path is replaced |
| `issue_root` | `{"holder", "ops", "objects"?, "recipients"?, "expires_in", "pools"?}` | Root handle, standing in for an owner-signed rule |
| `revoke_grant` | `{"handle"}` | Trusted revocation |
| `clock.advance` | `{"seconds"}` | Elapsed virtual time |
| `clock.certain` | `{"certain"}` | Mark the clock trustworthy or not |
| `pause.arm` | `{"point"}` | Pause the next request reaching `write.admitted` or `send.admitted` |
| `resume` | `{}` | Release the most recent pause |
| `pool` | `{"pool"}` | `{"limit", "reserved", "spent"}` |
| `journal` | `{}` | All journal entries |
| `shutdown` | `{}` | Exit |

**While a request is paused, the broker keeps serving the control channel and every other peer, but not the paused peer.** This is how tests force an ordering such as admit, revoke, commit, or a second peer committing in the middle of the first one's request.

## Receiver channel

Broker to receiver: `{"recipient", "idem", "body"}`. Receiver to broker: `{"idem", "ok"}`. The broker ignores replies whose `idem` doesn't match the one it is waiting for. No reply within the acknowledgment timeout means the outcome is `uncertain`.

The receiver appends each message that arrives to `<root>/receiver.jsonl`, one JSON object per line, **before** acknowledging it.

## Observer interface

The observer doesn't use this protocol to learn outcomes. It reads two things directly:

```
<root>/store/names.json                 {"name": "object-id", ...}
<root>/store/objects/<oid>/<n>.data     bytes of version n, from 1
<root>/store/objects/<oid>/<n>.json     attribution: decision, chain, holders
<root>/receiver.jsonl                   one line per message that arrived
```

A broker in any language must produce this layout. A version's `.data` file is renamed into place last, so a reader never sees a half-written version.
