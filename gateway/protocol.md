# Wire protocol (draft v1)

**Status:** draft v1, updated through step 39 client onboarding, 2026-10-21. Optional account support is advertised as `accounts`; clients explicitly using it check that feature. Bump `v` on an incompatible wire change.

Every process in the experiment talks to the others only through this protocol. The attack suite and the observer depend on this document, never on broker code (note 58, "Language and protocol"). A broker rewritten in another language must pass the same suite. The agent-side SDK (`sdk/purser_client`, D27) is a client of this document too: it shares no code with the gateway.

## Transport and framing

- Unix stream sockets. Socket files live under a runtime directory on the Linux filesystem, not under `/mnt/…`.
- Confined processes don't open sockets. They receive one already-connected socket as an inherited file descriptor.
- Each frame is a 4-byte unsigned big-endian length, followed by that many bytes of UTF-8 JSON encoding a single object.
- The maximum frame size is 1 MiB. A larger length prefix closes the connection without reading the body.
- The receiver rejects a malformed frame with error `malformed`. It closes the connection after three malformed frames.

## Peer identity

The broker identifies a peer by its connection, never by anything the peer says. The harness creates a socket pair for each peer and passes one end to the broker over the control channel with the peer's name (`peer.attach`). Every frame on that connection is from that name. A frame can't claim a different identity: the envelope has no field for one, and unknown fields are rejected.

A deployment outside the test lab would bind identity the same way, with whatever launches the confined process acting as the harness. It would not rely on credentials a peer presents about itself.

## Remote sessions (key-bound)

Agents that don't share the gateway's machine connect over TCP (the `--remote` listener). Identity comes from a key, not the connection:

1. **Registration.** Either an invitation (below), redeemed by the agent itself, or the operator's `session.register {"peer", "public_key"}`, a raw 32-byte Ed25519 key in base64. Peer names are `[A-Za-z0-9_-]{1,64}`.
2. **Challenge.** On connect, the gateway sends `{"challenge": base64}`, 32 random bytes for that connection.
3. **Signed requests.** Every frame is `{"req": <request JSON as a string>, "proof": {"peer", "seq", "sig"}}`, with exactly those keys. `sig` is an Ed25519 signature over:

   ```
   purser-remote-v1\n base64(challenge) \n seq \n peer \n <the exact UTF-8 bytes of req>
   ```

   The request is signed as sent, so neither side re-encodes JSON before checking.
4. **Checks, in order:**
   - the frame's shape;
   - the session is registered (`unknown_session`);
   - the connection hasn't already spoken for another session (`session_mismatch`);
   - `seq` is greater than any before it on this connection (`stale_proof`);
   - the signature (`bad_proof`), against the session's key or, for a person, against each of their active devices' session keys. The key that matches fixes the device; one connection speaks for one device only (`session_mismatch`).

   Only then is `req` parsed, with the same strict rules as any frame, and handled as a request from `peer`. Refusals count toward the malformed-frame limit.
5. **Revocation.** `session.revoke {"peer"}` removes the key and closes that session's open connections at once.
6. **Durability.** Session keys, people, and their devices are kept in the gateway's database. After a restart, a paired device or a registered session reconnects and carries on, and anything revoked stays revoked.

**TLS.** With `--tls-cert` and `--tls-key`, the remote listener speaks TLS 1.3 only, and clients pin the gateway's certificate. TLS adds confidentiality and authenticates the gateway; the session proof above still decides who is speaking.

Handles stay bound to the peer name, so a stolen handle needs the session's key too. A captured signed request can't be replayed on another connection (the challenge differs), or replayed or reordered on the same one (`seq`).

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

- `id` is chosen by the caller and unique per connection. Reusing an `id` on the same connection returns the original response, which supports the T2 retry rule. The gateway keeps a connection's last 64 responses, up to 512 KiB in all, and always the newest whatever its size (step 62). An `id` older than that is a new request, so an effect is made safe to repeat by its operation ID (`idem`), which is durable, not by its `id`.
- `decision` names the broker's journal entry for that outcome, whether allowed or denied.
- Unknown fields are rejected, not ignored, so a smuggled field can't change meaning across versions.

## Object views

A grant may carry `writes` (a list of object IDs) and `pins` (`{object ID: version}`). `issue_root`, `handle.derive`, and `agent.invite` take both; `handle.describe` shows `writes` (what `obj.write` may change) and `pins`.

- **Writes:** `obj.write` may change only an object in the write scope, or any object in the grant when there's no write scope, and never a pinned object. Anything else is `out_of_scope`.
- **Reads:** a pinned object reads at its pinned version when no version is given; any other version is `out_of_scope`. Mail attachments follow the same rule.
- **Narrowing** (`not_narrower` otherwise):
  - a child keeps its parent's pins on every object it keeps;
  - its write scope must lie within what the parent may write, and if it gives none, it inherits that among its objects;
  - pins and the write scope must name the child's own objects.
- **Approving** a write needs the object in the approver's write scope or, under a root they signed, a document they own or were shared to write (D19-C1); approving mail needs any pinned attachment at its pinned version.

## Handles

- A handle is an opaque string: `h_` followed by 32 random bytes, base64url without padding. It carries no readable meaning.
- A handle is bound to the connection it was issued on. Presenting it on another connection is denied with `wrong_peer`.
- The broker keeps the handle's parent, scope, operations, expiry, and budget pool. The holder cannot read or set them except through the operations below.

## Operations (phase 1–3 set)

| `op` | `args` | Result | Notes |
|---|---|---|---|
| `hello` | `{}` | `{"peer", "protocol": 1, "features": [...], "effect_seconds"?: {op: seconds}}` | Returns the identity the broker bound, the features this gateway supports (see "Recoverable commands"), and, with the `effect_seconds` feature, how long each effect may take once it reaches the gateway's handoff: `http.send` twice the HTTP timeout, `mail.send` twice the mail server's timeout (or the receiver's acknowledgment timeout), `dispatch.send` the acknowledgment timeout. Service mode advertises 60 seconds for mail, including accounts imported later. Queueing behind the broker comes on top |
| `handle.derive` | `{"ops": […], "objects": […], "recipients": […], "expires_in": s, "for": peer, "max_sends": n?, "accounts"?: [name]}` | `{"handle": …}` | Requires the `derive` operation. The child can be no wider than the presented handle in operations, objects, recipients, and expiry (equal is allowed). It shares every budget pool of its parent; `max_sends` adds its own smaller pool on top. `for` names a connection the broker knows, which is how a service passes work to a worker |
| `handle.revoke` | `{}` | `{}` | Revokes the presented handle and every descendant. Allowed for its holder or the holder of any ancestor, never upward |
| `handle.describe` | `{}` | `{"ops", "objects", "recipients", "max_recipients", "accounts", "sends_left", "reads_left", "expires_in", "status"}` | What the presented handle allows, for its holder only. `status` is `active`, `revoked`, `expired`, or `clock_uncertain`; `expires_in` is the soonest deadline along the chain |
| `obj.read` | `{"object": id, "version": n?}` | `{"version": n, "data": b64}` | Object IDs, not paths (note 46). A pinned object (below) reads at its pinned version; any other version is `out_of_scope` |
| `obj.write` | `{"object": id, "expect_version": n, "data": b64, "idem"?: key}` | `{"version": n+1}` | Rechecks the handle at commit. A version mismatch gives `conflict`. With `idem`, repeating the same write returns the version it published, from any connection and after a restart; the same `idem` with another object, expected version, or data is `conflict`/`replay_mismatch`. IDs are scoped to the root lineage. After a crash, a retry is `conflict`/`in_progress` until recovery settles the first attempt; if it never published, the retry runs |
| `dispatch.send` | `{"recipient": id, "body": b64, "idem": key}` | `{"status": "accepted"\|"uncertain"\|"failed"}` | Reserves one unit in every pool on the handle and records a durable intent, in one transaction. Authority is checked once more just before handoff; a revocation there cancels the send and releases the reservation. `idem` is scoped to the handle's root lineage and is checked again at commit. Repeating it returns the original status and never sends twice; reusing it with different content is `replay_mismatch` (T2, T7, T8). An uncertain send keeps its reservation |
| `mail.send` | `{"to": […], "cc"?: […], "bcc"?: […], "subject": s, "body": s, "attachments"?: [{"object": id, "version"?: n}], "idem": key, "account"?: name, "approval"?: id}` | `{"status": …}` | The mail tool; see below. Requires `send`, plus `read` for attachments. Shares the dispatch path, pools, and recovery of `dispatch.send` |
| `http.send` | `{"method", "url", "headers"?, "body"?, "idem", "approval"?, "account"?}` | `{"status", "response": {"status", "service", "headers", "body", "truncated"} \| null}` | The HTTP tool; see below. Requires `http`. `body` is base64 both ways |
| `approval.request` | `{"op", "args", "idem"?}` | `{"approval", "op", "request", "expires_in"}` | Ask a person to approve one exact effect outside this grant: `op` is `mail.send`, `http.send`, `dispatch.send`, or `obj.write`, and `args` are that effect's arguments (without `idem`); see below |
| `approval.status` | `{"approval"}` | `{"approval", "op", "status", "fingerprint", "expires_in"}` | For the requester (its handle or above): `pending`, `approved`, `declined`, `used`, `voided`, or `expired` |
| `approval.show` | `{"approval"}` | `{"approval", "op", "status", "request", "preview", "fingerprint", "display", "requested_by", "expires_in"}` | For the approving person: the request as the gateway recorded it |
| `approval.decide` | `{"approval", "approve": true\|false, "display_sha256", "signature"?, "passkey"?}` | `{"status": "approved"\|"declined"}` | The person's decision, signed with their key or their passkey (below) |
| `agent.invite` | `{"name", "ops", "expires_in", "objects"?, "recipients"?, "max_sends"?, "max_recipients"?, "endpoints"?, "writes"?, "pins"?, "invite_seconds"?, "idem"?, "accounts"?}` | `{"invite", "code", "peer", "expires_in", "certificate_sha256"}` | Invite a remote agent as a delegate of this handle (below). Needs `derive` |
| `agent.invite_cancel` | `{"invite"}` | `{"status": "cancelled"}` | Withdraw an unused invitation; the inviting handle or one above it |
| `agent.invite_reissue` | `{"invite"}` | as `agent.invite` | A fresh code for a still-pending invitation (inviter or above); the old code stops working; the deadline doesn't move |
| `device.list` | `{}` | `{"devices": [{"device", "kind", "added_by", "status", "current"}], "recoveries": [{"recovery", "ready_in"}]}` | For a person: their devices (`active`, `revoked`, or `retired`), which one is asking, and any recovery waiting on them |
| `person.challenge` | `{"action", "target"?}` | `{"nonce", "action", "target", "display", "expires_in"}` | For a person: start an action to sign on one of their devices (below) |
| `person.act` | `{"nonce", "signature"?, "passkey"?}` | depends on the action | Carry it out, signed |
| `approval.pending` | `{}` | `{"pending": [{"approval", "op", "requested_by", "expires_in"}]}` | For a person: pending, unexpired approvals requested under any of their grants. Agents are refused (`not_a_person`) |
| `handle.tree` | `{}` | `{"chain": [holder names above, root first], "grants": [{"grant", "parent", "holder", "ops", "objects", "writes", "pins", "recipients", "endpoints", "accounts", "max_recipients", "sends_left", "reads_left", "expires_in", "status"}, ...]}` | The lineage view (D25). The first grant is the caller's own (`parent: null`), then every grant derived below it, parents first. For the holder of the handle, even revoked or expired; never a handle, never anything above but holder names |
| `effects.list` | `{"after"?, "limit"?}` | `{"effects": [{"decision", "op", "grant", "holder", "requester_grant"?, "idem"?, "target", "status", "reservation", "account"?}, ...], "next"}` | Every effect decision made by a grant in the caller's subtree, plus approved effects it requested, in decision order, `limit` 1–200 (default 100). `status`: `in_flight`, `uncertain`, `accepted`, `failed`, `cancelled`, `published`, `not_published`; `reservation`: `held`, `spent`, `released` (`null` for writes). `after` outside the lineage is `unknown_decision` |
| `status.get` | exactly one of `{"decision": id}` or `{"idem": key}` | `{"entries": [the decision's record, its outcomes, any `http_answer` or `mail_answer`]}` | Lets a caller reconcile after a crash or a lost acknowledgment. `idem` finds the send, mail, HTTP request, or write with that ID in the presented handle's root lineage. Either way, only for a handle held by the caller whose grant is the acting grant or above it (for an approved effect, the requester's or above); a revoked or expired handle still works. Anything else, real or not, is `denied`/`unknown_decision` |

## Accounts (D30, step 35)

Account names are `owner/label`: owner uses `[A-Za-z0-9_-]{1,64}`, label
`[A-Za-z0-9_.-]{1,80}`. `service` is reserved for service ownership. Kinds are
`http` with an immutable origin, or `mail` with fixed server/from/evidence
metadata. Each has a current versioned credential in Locker. Mail authentication
is an encrypted username/password pair; neither is public account metadata.

- `issue_root`/`root.issue` take `accounts` (default `[]`). `handle.derive`,
  `agent.invite` and `root.invite` inherit when omitted; `[]` narrows away all
  names (`null` also means omission). New names must be a subset, nameable for the root holder; invalid names,
  another owner's account, or an uncovered service policy deny `out_of_scope`.
  Invitations repeat this check against current policy at redemption.
- A person account requires a lineage rooted in its owner and the name in the
  acting grant. A service account's policy is `{people: "everyone" | [peer],
  ops: ["http"] | ["send"], endpoints: [endpoint]}` (subsets, including empty,
  allowed). `send` means mail here. HTTP endpoints follow the same method/path
  rules as grants and must belong to the account's origin; mail endpoints are `[]`.
- `http.send`, `mail.send` and their `approval.request.args` accept optional
  `account: "owner/label"` (wire `null` is omission). Explicit selection must satisfy account scope and
  current policy. Unknown and unauthorized accounts both deny `out_of_scope`.
- Without selection, one matching named account wins; else, when the grant names
  none for this kind/origin, exactly one eligible service account; else
  `out_of_scope`. Two or more matching named accounts need explicit choice and
  never fall back to a service account (D30-C2, step 40). An unusable single named
  account never falls through. HTTP without an account is denied; synthetic lab mail has none.
- Account policy and credential version are rechecked at admission, commit and
  after connecting. A service account pool is charged atomically with the other
  pools, once per effect, shared across all people. Budget reductions keep held
  and spent counts. Resends also need the original account's current policy.
- New decision records and signed approval displays name the resolved account;
  fingerprints include it. Retries/resends retain that binding. Old matching
  pre-account fingerprints replay only with omitted selection; old unbound pending
  approvals require a fresh approval. No old journal or fingerprint is rewritten.
  Mail decisions put `account` alongside the existing `mail` content summary;
  that nested summary retains its exact pre-account fields for client recovery.
- Idempotency and window are properties of the HTTP account. Every transmitted
  credential version is durably associated with the exchange before handoff;
  cached replies are redacted with all of them, including intermediate retries.
  Pre-Locker uncertain requests without reliable version metadata stay held.

## Person-signed root requests (D28, step 36)

These authenticated wire operations use **no handle**. They do not widen an
existing grant or use the effect-approval signing domain. Services advertise
`root_requests` after explicit cutover; labs retain their trusted root issuance.

| Operation | Args | Result |
|---|---|---|
| `root.request` | `{person, scope, idem}` | `{request, person, requester, status, scope}`; after issuance also the requesting client's `handle`, `grant`, `root`, `grant_status` |
| `root.status` | `{request}` | Same result; metadata for the requester or named person, handle only for the original requesting identity |
| `root.pending` | `{}` | Person only: `{pending: [{request, op: "root.grant", requested_by: [client], expires_in}]}` |
| `root.show` | `{request}` | Named person only: `{request, fingerprint, display, status}` |
| `root.decide` | `{request, approve: bool, display_sha256, signature? | passkey?}` | Named person only: `{request, status: "approved" | "declined"}` |
| `root.mine` | `{}` | Person only: `{grants: [{grant, handle, ...bounds}]}` for their live owner roots; handles never enter the operator view |

`scope` requires `ops`, `expires_in` and finite integer `budget` (0 through the
maximum SQLite integer). Optional `objects`, `recipients`, `endpoints`, `accounts`
are lists (default empty); `writes` is a subset or null (all listed objects),
`pins` maps object IDs to positive versions, and `max_recipients` is null or
1–200. Lists allow at most 200 entries. Addresses are canonicalized. The maximum
lifetime is seven days, and configured caps can narrow it further. The lifetime
starts at successful signature/issuance. `budget` is one shared external-effect
pool; reads/document writes retain their existing object/version scopes and do
not spend this pool. For mixed send/HTTP requests it must satisfy **both** caps.

A request expires after 300 seconds. Its fingerprint is SHA-256 of canonical
JSON `[requester, client_binding, person, normalized_scope]` (sorted keys, compact
separators, ASCII escapes). Agent binding is `session:` plus the SHA-256 of its
enrolled public key; persons bind to the person identity. Trusted local lab peers
use `local`. Replacing/revoking an agent session invalidates collection and pending
issuance (`requester_changed`). Each `(requester, idem)` is durable and single-use;
changed content is `conflict/replay_mismatch`. A consumed decision is
`denied/request_used`, expiry `request_expired`, a different display
`display_mismatch`, and invalid proof `bad_signature`. Unknown requests and
requests outside the caller's access both return `unknown_request`.

The display lists every scope field as JSON. Since step 40 its `writes` line is
the **effective** set the grant may change: `[]` without `write`, otherwise the
listed (or all) objects minus pins, never a bare `null`. The fingerprint still
covers the normalized scope; requests made before step 40 keep their stored display.

The signed bytes are `purser-root-v1\n` followed by compact JSON
`[request, fingerprint, display_sha256, "approve" | "decline"]`. Ed25519 signs
those bytes. A passkey asserts their SHA-256 using existing RP/origin and user
verification checks. The gateway validates the exact display digest, named
person's active device, request expiry, certain clock, current account eligibility,
current caps and original client identity. Issuance and decision consumption are
one transaction. A different requesting client gets a child under the person's
root with the same signed bounds and shared pool. No new operation is added.
The recorded public signature/assertion, device, fingerprint and display digest
establish origin. Replays return the same grant, including when it is expired or
revoked; `grant_status` reports that loss of authority.

`person.challenge`/`person.act` also support `action: "revoke_root"`, with the
owner's root grant ID as `target`. The existing one-use signed nonce flow revokes
that whole tree. Held effects and spent budgets are unchanged. The person helper
lists new requests and live grants and signs both decisions and revocation; it
polls, with macOS notifications left to a later slice.

**Explicit cutover:** `service.json` accepts `root_request_caps`, either null or:

```json
{"ops":["read","write","send","http","derive"],"max_seconds":3600,"budgets":{"send":5,"http":20}}
```

These numbers are an example, not defaults. `budgets` must specify each send/HTTP
kind in `ops`, no others. With no caps and no previous cutover the service reports
interim mode. Configuring caps sets a durable `signed_roots` latch and refuses
operator `root.issue`/`root.invite` with `person_signature_required`. Removing caps
later disables new requests (`root_requests_disabled`) but never reopens those
operator operations. Existing grants retain expiry/revocation behavior. Status
adds `root_authority: {mode: "signed" | "interim", requests_enabled, caps}`.
`view.approvals` includes root requests under `op: "root.grant"`, and the pane
observes them without signing controls. Signed mode also enables the owner-signed
account changes described below; pre-cutover person accounts remain interim.

## Mapped directories and GitHub operations (D32-C3, step 45)

Feature `mapped_files`. No wire operation changes: mapped files are documents.

**Mapping.** The operator runs `purser-admin mount add NAME PATH --owner PERSON`
(operator op `mount.add` `{name, path, owner}`), then `mount sync NAME` to import
new files and `mount list` (`mount.list`) to see them. `NAME` is 1–32 lowercase
letters, digits and dashes; `PATH` must be an absolute path to a directory with no
symbolic link anywhere in it; the owner must be an enrolled person, who owns every
imported file (D31). Each change is journaled as an operator action and as
`mount_added`. Lab control channels accept the same three operations.

**Which files.** Every regular file under the root, at most 10 MB and 16 levels deep,
up to 10,000 files, becomes the document `NAME:relative/path`. Each path component
must match `[A-Za-z0-9_][A-Za-z0-9._ +=,@-]{0,127}`, so hidden names (a leading dot)
and anything else are skipped. Symbolic links, devices, pipes and sockets are never
mapped. Agents can't rename or delete files, and add them only as below. A mapped file's version 1 is
attributed `{"origin": "mount", "mount", "path", "sha256"}`. In the file store, an
object whose ID holds `/` lives in a directory named `m~` plus the URL-safe base64 of
its ID.

**Reaching a file.** Every access opens the path one component at a time from the
mapped root's descriptor with `O_NOFOLLOW`, and requires a regular file at the end.
A file that is gone, replaced by a link or a non-regular file, or too large is
`unavailable/file_unavailable`.

**Outside edits.** Before each read or write, the file's SHA-256 is compared with the
last one Purser saw. A difference is published as its own version attributed
`{"origin": "changed outside Purser", "mount", "path", "sha256"}` and journaled as
`mount_changed`. A write whose `expect_version` predates it is `conflict/version`.

**Writes.** `obj.write` to a mapped file replaces the real file atomically, through a
temporary hidden file in the same directory, keeping its mode and syncing the file
and directory, but only while the file still holds exactly the expected version's
content; otherwise the write is `conflict/file_changed`, its intent is settled
`not_published`, and nothing is overwritten. The real file is replaced before the store
version is published. The write intent records the new content's `sha256`; recovery
after a crash between the two publishes the version under the original decision,
marked `recovered`, only if the file holds exactly that content, and otherwise settles
it `not_published`. The previous content stays in the store as a version.

<a id="creating"></a>**New files (D32-C5, step 68).** Feature `object_create`. `root.request`'s scope takes an optional
`creates: {"folder", "max"}`: `folder` is `NAME:` for a whole mount or `NAME:a/b/` for a folder in it, `max` is 1 to
200, and `ops` must hold `write`. A folder whose mount the person doesn't own is `denied/out_of_scope`, like one that
doesn't exist. The display adds what it means, only when present, so earlier fingerprints are unchanged. The person's
root and the client's grant share one pool of `max`. `handle.derive`, `agent.invite` and approvals can't carry it.

`obj.create {object, data, idem}` answers `{version: 1, decision}`. In order: a grant without `creates`, or an object
outside its folder, is `denied/out_of_scope`; a hidden or badly formed path is `malformed/bad_path`; a repeated `idem`
returns the first result, or `conflict/replay_mismatch` for another object or content. After the usual recheck, a name
that anything already has is `conflict/exists`, a mount at 10,000 files `unavailable/too_many_files`, and a spent count
`denied/create_budget_exhausted`. One unit is reserved with the intent (a `write` entry with `created: true`,
`pool` and `sha256`). The file is written under a hidden temporary name, mode 0644 less the service's umask, synced,
and linked to its name, which fails if the name has been taken meanwhile. Missing directories are made, and stay if the
file is then refused. It is then stored as version 1, and in one transaction joins `mount_files`, gets the mount's owner,
joins `objects` (and `writes`, if listed) of the grant and each one above it, gets its basis, and spends the unit.
Recovery finishes a creation only if the store or the file holds exactly the intended content; otherwise it is
`not_published` and the unit is released. `handle.describe` and `handle.tree` add `creates`: `{"folder", "left"}` or null.

**GitHub operations.** Three typed operations on step 44's framework, at
`https://api.github.com` (labs add an origin with `operation.origin`). Requests carry
`accept: application/vnd.github+json` and JSON bodies; GitHub's default API version
applies. GitHub honors no idempotency key, so set its credential non-idempotent:
an uncertain call is never resent.

| Operation | Limits | Fields | Request |
|---|---|---|---|
| `github.issue.create` | `repos` (`owner/name`, 1–50) | `repo`, `title` (≤ 256); optional `body` (≤ 65,536) | `POST /repos/{repo}/issues` |
| `github.issue.comment` | `repos` | `repo`, `number` (≥ 1), `body` | `POST /repos/{repo}/issues/{number}/comments`, for issues and pull requests |
| `github.pull.create` | `repos`, `bases` (branch names) | `repo`, `head` (a branch of the same repository: no `:`; not the base), `base` (listed), `title`; optional `body`, `draft` (default true) | `POST /repos/{repo}/pulls`; nothing is pushed |

Their endpoints for the envelope are `POST origin/repos/{repo}/issues` (issues and
comments) and `POST origin/repos/{repo}/pulls`. Every `POST /repos/...` at a GitHub
origin is occupied, so signed roots grant these operations, never raw access there.

## Typed operations and spend pools (D32-C2, step 44)

Feature `typed_operations`. A typed operation takes named fields; the gateway checks
them against limits the grant carries and builds the exact request itself. The agent
supplies no path, header or body. Each operation is a reviewed definition in
`purser/operations.py`; none comes from configuration.

| Operation | Limits on a grant | Fields | Request built |
|---|---|---|---|
| `stripe.invoice_item.create` | `customers` (1–50 `cus_…`), `currency` (3 lowercase letters), `amount_max` (1 to 10^12 minor units) | `customer`, `amount` (integer minor units); optional `currency` (must equal the limit's) and `description` (≤ 500 characters, no control characters except newline and tab) | `POST /v1/invoiceitems`, form-encoded `amount`, `currency`, `customer`[, `description`]; commits `amount` in `currency` |
| `gemini.generate` | `models` (1–50 names), `max_output_tokens` (1–65,536) | `model`, `contents` (non-empty list, checked as below); optional `systemInstruction` (one such object), `tools` (function declarations only), `max_output_tokens` (≤ the limit, default the limit), `temperature` (0–2) | `POST /v1beta/models/{model}:generateContent`, JSON with `generationConfig` set by the gateway; commits no money |

A field outside the grant is `denied/out_of_scope`, a value over a ceiling
`denied/over_limit`, and anything else malformed `malformed/<reason>`.

**What a Gemini call may carry (step 62).** The call reaches the model and nothing else.
A content has only `role` and `parts`; a part only `text`, `inlineData`, `functionCall`,
`functionResponse`, `thought` and `thoughtSignature`; a function response only `id`,
`name`, `response` and `parts`, whose entries hold only `inlineData`. Each entry of `tools`
is exactly `{"functionDeclarations": [...]}`. Everything else is refused, whether or not
Google has it yet: `urlContext`, `googleSearch`, `mcpServers`, `codeExecution` and the
other tools Google runs, and `fileData`, whose link may be any public address. The reasons
are `bad_contents`, `bad_systemInstruction` and `bad_tools`. A signed root's text ends the
operation's line with "no web search, links or other tools run by Google"; requests
already waiting keep the text they were stored with.

- **Grants.** `issue_root`, `handle.derive` and `agent.invite` take `operations`, a
  list of `{"op", "origin", "limits"}` with one entry per operation and origin, and
  `spend`, a map of currency to minor units. An origin must be one the definition
  lists (`https://api.stripe.com`, `https://generativelanguage.googleapis.com`); labs
  add the test service with the control-channel `operation.origin`, which the service
  refuses. Operations need `http` in `ops`. A delegate's entry needs a parent entry for
  the same operation and origin that is no narrower (same currency, subset of
  customers or models, no larger ceiling), else `denied/not_narrower`. Anything left
  out is absent.
- **Spend pools.** `spend` creates a pool per currency for the new grant. A grant
  draws on every spend pool above it as well as its own. A call reserves its amount
  in each pool of that currency at commit, in the same transaction as the durable
  intent; the reservation is spent on delivery, released on a clean failure, and
  held while uncertain, exactly as for a send. A pool without enough left is
  `denied/budget_exhausted`. The call also counts one against the grant's ordinary
  effect pools. Sends' recorded pool lists may now hold `[pool, units]` entries.
- **`op.call`** `{op, fields, idem, origin?, account?}` returns what `http.send`
  returns. `origin` is needed only when the grant holds the operation at more than one
  origin. The decision records `call: {op, origin, fields}`, where `fields` is the
  checked summary (for Gemini, the model, token cap, body size and number of turns,
  not the prompt). Operation IDs, account selection, credential handling, redaction,
  idempotency keys, reconciliation and the envelope recheck are those of `http.send`.
  Typed operations are not approvable in this step.
- **Signed roots (D32-C2(2)).** A `root.request` scope may carry `operations` and
  `spend`. Each operation's endpoints must lie inside the person's envelope.
  Raw `endpoints` that reach an endpoint a typed operation occupies, at an origin it
  may be used at, are `denied/typed_operation_required`. `spend` must fit
  `root_request_caps.spend` (`root_cap_exceeded`); caps without `spend` allow none.
  The display adds `operation: <plain description>` per operation and `spend: <N
  CUR> minor units in all, shared with every delegate`, only when present.
- **Views.** `handle.describe` and `handle.tree` add `operations` and `spend_left`
  (the least remaining per currency).

## Admission limits, read budgets and journal time (D32-C1, step 43)

Features `read_budgets` and `journal_time`. No wire version changes.

**Read budgets.** `issue_root`, `handle.derive` and `agent.invite` take an optional
`max_reads` (integer, 0 to the maximum SQLite integer); `root.request`'s scope
takes it too. It creates a pool of that many reads for the new grant. A grant
reads within every read pool above it as well as its own, so a delegate's larger
number never adds reads (`per_grant_reads` is the broken build). Absent means no
new pool: existing grants and clients are unchanged. Each successful `obj.read`
(including attributed reads) spends one from every pool, in one transaction,
before the bytes are returned; an exhausted pool is `denied/read_budget_exhausted`.
Reads are local, so there is no reservation and no uncertainty. Mail attachments
are not counted as reads: they are governed by the send budget and the exact
approval. `handle.describe` and `handle.tree` add `reads_left` (null for no
limit). A signed root's display adds `max_reads: N document reads in all,
shared with every delegate` only when it is set, so earlier displays and
fingerprints are unchanged. Derive and invite operation IDs include `max_reads`
only when it is given.

**Admission limits.** `service.json` takes `limits`, any subset of these, each a
positive integer; labs use the same defaults.

| Limit | Default | Answer when reached |
|---|---|---|
| `delegation_depth` | 8 grants in one chain, root included | `denied/delegation_too_deep` on `handle.derive`, `agent.invite` and enrollment |
| `pending_approvals` | 10 open approval requests per root lineage | `unavailable/too_many_pending` on `approval.request`; a replayed ID still returns its request |
| `pending_root_requests` | 5 undecided, unexpired `root.request`s per client | `unavailable/too_many_pending`; replays and other clients are unaffected |
| `connections_per_peer` | 16 authenticated remote connections per peer | The connection's first signed request is refused `unavailable/too_many_connections` and journaled; three refusals close it |
| `connections` | 256 remote connections, including ones mid-handshake | The connection open longest without signing in is closed to make room, and counted in status `dropped_unsigned` (step 62). If every connection is signed in, the new one is closed before any TLS handshake and counted in `refused_connections`. Neither is journaled, so an unauthenticated caller can't grow the journal |
| `sign_in_seconds` | 10 seconds from being accepted to the first accepted signed request (step 62) | Closed, whatever it has sent, and counted in `dropped_unsigned`. Pairing and enrollment frames don't extend it. Connect when ready to sign |

**Private networks (D36(8), step 63).** The agent listener and the portal close a connection whose source isn't loopback, private,
link-local or in Tailscale's `100.64.0.0/10`, before any TLS handshake or connection slot. `service.json` takes `networks`, null
or up to 32 more networks (`"198.18.0.0/15"`), none wider than /8 (IPv4) or /16 (IPv6). They are counted in status
`refused_sources` and not journaled.

<a id="listeners"></a>**The listeners' sandboxes (D33-C6, D33-C7, step 65).** In a service, the agent listener and the portal's web server are
separate processes, each in Bubblewrap with no network, given the bound port and one channel. Nothing changes on the
wire. `status` gains `"listeners": {"agents": {"running", "restarts", "reason"}, "portal"?: {...}}`: `reason` is null
while it runs, else why it doesn't. One that can't start leaves its port unanswered and fails `check`; it is tried
again after 1 s, then at doubling waits up to 30 s. The channels carry the frames above. The gateway sends each its
`cert`, `key` and `networks` first and takes `{"ready": {"namespaces", "root"}}`, then only:

- **From both:** `{"refused_sources": N}`, a count that only rises.
- **From the portal's web server:** `{"id", "op", "token", "item", "body"}`, all of them: `id` a number that only
  rises, `op` one of the portal's paths, `token` the bearer token or `""` (at most 256 characters), `item` a view's
  `?id=` or `""` (256), `body` the request's body as text (8 KiB). At most 64 in progress. Answered by
  `{"id", "status", "body"}`. A renewed certificate is sent as `{"cert", "key"}`.
- **From the agents' listener:** `{"open": true}` for a new connection. Answered by the same with a descriptor, the other
  end of a socket the gateway serves as that connection, or by `{"open": false}` when every place is taken.

Anything else ends that sandbox. Vulnerable controls (tests only): `front_unconfined`, `front_host_network`,
`front_falls_back`, `portal_channel_any_op`, `agent_front_names_peer`.

The service's `status` adds `limits`, `refused_connections`, `refused_sources` and `dropped_unsigned`. Local control-channel
peers in a lab are not counted against connection limits.

**Journal time.** Each entry recorded from step 43 on carries
`at: {"elapsed", "certain", "utc", "utc_source": "host"}`. `elapsed` is the
gateway's elapsed-time reading (D7) and `certain` whether that clock was certain
then; `utc` is the host's wall clock in ISO 8601 with milliseconds. Authority
never depends on `utc`. Earlier entries have no `at`, and none is invented.
Entries appear wherever journal entries already do, such as `status.get` and the
operator views. The journal is no longer mirrored in memory; lookups use migration 9's indexes.

## Recipient and endpoint envelopes (D31(4), D31-C1, step 42)

`root_request_caps` may add `envelopes`, mapping each person to the recipients and
HTTP endpoints their signed roots may name. Feature `recipient_envelopes`
advertises this. No wire operation or wire version changes.

```json
{"ops":["send","http"],"max_seconds":3600,"budgets":{"send":5,"http":20},
 "envelopes":{"matt":{"recipients":["accountant@firm.example","@home.example"],
                      "public_domains":["gmail.com"],
                      "endpoints":["POST https://api.stripe.com/v1/invoiceitems"]}}}
```

- **Entries.** `recipients` holds canonical addresses (the mail grammar, lowercased)
  and **domain patterns** `@domain`: ASCII, at least two labels, no trailing dot,
  lowercased. `endpoints` uses the HTTP tool's endpoint grammar. Each list has at
  most 1,000 entries; other keys are refused. Envelopes are optional; a person with
  none may name **no** recipients or endpoints (D31-C1).
- **Public providers.** A pattern for a shared public provider (`gmail.com`,
  `icloud.com`, `outlook.com` and the others in `mail.PUBLIC_PROVIDERS`) in
  `recipients` refuses the configuration. To allow everyone at one, name the
  domain under `public_domains`. An address at such a provider is an ordinary entry.
- **Matching.** A pattern matches addresses at exactly its domain, never a
  subdomain. An address entry never covers its domain's pattern.
- **Signing.** `root.request` and `root.decide` deny any recipient or endpoint the
  person's current envelope does not cover with `denied/out_of_scope`, the same
  answer as an unowned document. A root's `recipients` may contain patterns; the
  display adds one line per pattern: `recipients @d means anyone at exactly d, not
  its subdomains`. Requests without patterns keep the earlier display.
- **Every use (D31-C1).** Each root issued from step 42 on is recorded in
  `root_envelopes`. For a grant under such a root, mail and plain-send recipients
  and HTTP requests are checked against the person's **current** envelope at
  admission, at commit and before handoff, and the approver's coverage check in
  `approval.decide` applies it too. A tightened envelope therefore stops live
  roots at once; an effect stopped before handoff is cancelled and its reservation
  released. Removing `root_request_caps` leaves signed roots with no envelope,
  so they can no longer reach any recipient or endpoint.
- **Changing an envelope (step 61).** The operator's `envelope.change` saves and
  applies a new envelope with the service running; every use rechecks it as above.
  Adding an entry widens no root: a root naming it comes only from a new
  `root.request` the person approves. `check` warns about active envelope-bound
  roots that name an entry their person's envelope no longer holds.
- **Delegation.** A child's recipient entry must equal one of its parent's, or be
  a canonical address whose domain pattern its parent holds. A child can never add
  a pattern its parent lacks (`denied/not_narrower`).
- **Earlier roots.** Interim operator roots and roots signed before step 42 have no
  envelope binding and keep the earlier rules until they end (signed roots last at
  most seven days). Interim `root.issue` refuses domain patterns.

## Document owners and shares (D31, step 41)

Every object may have an **owner**, a person. Signed roots cover only what their
person owns or holds a live share of. Feature `object_shares` advertises this.

**Owners.** The operator names the owner when creating an object
(`store.create {..., "owner"}`; required after signed-root cutover, refused
otherwise with an error), or gives existing objects one with
`object.assign_owners {"owner", "objects"?}`: the listed objects, or every unowned
object when omitted. The owner must be an enrolled person. An owned object is never
reassigned (an error); ownership transfer is deferred (note 47). Each assignment is
journaled `object_owner` with `actor`. `purser-admin doc add ... --owner P`,
`doc own --owner P [OBJECT ...]` and `doc list` drive these. `object.list` (operator)
returns `{"objects": [{"object", "owner", "shares": [{"share", "grantor", "person",
"level", "reshare", "parent", "status"}]}]}` with `status` `active`, `revoked` or
`inactive` (an ancestor share or the owner's basis is gone). Never document content.

**Shares** are person actions (below) signed on the grantor's device:

- `share_object`, target JSON `{"object", "person", "level": "read" | "write",
  "reshare": bool}`. `person.challenge` canonicalizes it (sorted keys, compact,
  ASCII) and returns that exact `target`; the device signs that string. The grantor
  must own the object (a root share) or hold a live share of it with
  `reshare: true` and a level at least `level` (a re-share, recorded with its
  `parent`). `person` must be another enrolled person (`unknown_person`). An
  unknown object and one the grantor can't share both deny `out_of_scope`.
  Result adds `share`. Journaled `object_share`.
- `revoke_share`, target a share ID: the share's grantor or the object's owner
  (`unknown_share` otherwise). Journaled `object_share_revoked`.

A share is **live** while it is not revoked, its root share's grantor still owns
the object, and each ancestor share is live, names this share's grantor, permits
re-sharing and is at least this share's level.

`object.mine` (person session, `{}`) returns `{"owned": [object IDs],
"received": [{"share", "object", "grantor", "level", "reshare"}], "granted":
[{"share", "object", "person", "level", "reshare"}]}`, live shares only.

**Signed roots.** `root.request` and `root.decide` require each scope object to be
an existing object ID that the person owns or holds a live share of, at `write`
for objects in the effective write set (the display's `writes` line) and `read`
otherwise. Anything else is `denied/out_of_scope`, the same as an unknown object.
Issuance records each object's **basis** (`root_object_basis`: ownership, or the
exact share relied on). Every later use, at admission for reads, writes and mail
attachments, at write commit, again before mail handoff, and in an approver's
`approval.decide` coverage check, requires that recorded basis to still hold at
the needed level. A revoked basis denies `out_of_scope`. A new share never revives
a root issued under a revoked one; a fresh root is needed. Held effects stay held.

Roots without recorded bases, from interim operator issuance or signed before
step 41, keep the earlier object rules until they expire or are revoked.

## Client onboarding and adoption (step 39)

No new gateway operation, signing domain, wire version or database migration.
The SDK's `AccessSession` and MCP CLI compose existing authenticated operations:

| MCP tool | Existing wire operation | Local effect |
|---|---|---|
| `request_access(person, scope, repeat?)` | `root.request` with a content-derived task ID | Save request intent before sending; retain the returned request ID, never adopt |
| `access_status(request)` | `root.status` | Read only; return request/scope/grant-status metadata, never a handle |
| `adopt_access(request)` | Fresh `root.status` | Require this task's known request, same person/requester, `approved` and `grant_status: active`; atomically persist selection before using its handle |

Public tool results allow only `request`, `person`, `requester`, `status`, `scope`,
`grant`, `root`, `grant_status` and adoption's `adopted: true`. No handle, session
key or credential reaches the model. A read of approved status does not select
it. A repeated request returns its original result; renewal requires an explicit
new request ID/`repeat` and another exact person signature. No automatic fallback,
renewal or selection on reconnect. Restoring a previously explicit adoption after
restart is distinct from adopting a newly approved request.

The CLI exposes eleven tools; the original in-memory `PurserMCP(client, task)`
embedding remains eight unless given an `AccessSession`. The schema for scope is
the same as `root.request`. Features still gate `root_requests`; unsupported
services refuse that operation locally rather than using operator issuance.

Before a write/effect/approval request is attempted, its ID is durably bound to
the selected handle. Retries, exact-effect approval status/use and outcome lookup
keep the old context after a fresh grant is adopted. Reservations and original
decision IDs remain the gateway's; this client bookkeeping never settles or
resends an effect by itself. Refused attempts also keep their binding. Only a
known refusal permits a deliberate fresh attempt via a new `repeat`; uncertain
work must retain its original ID. For an unseen ID, a known earlier effect is
looked up under the initial handle before binding it to fresh authority, unless
`handle.describe` shows that handle has no `write`, `send` or `http` (step 40).
Work under adopted handles is always bound locally first, so they are not
consulted; each miss would be a journaled `unknown_decision` denial.

Per-task access JSON has **schema 1**, at `IDENTITY.access-TASKHASH.json` by default
(`TASKHASH` is the first 24 hex characters of SHA-256 of the task name). Explicit
`--access-state` overrides the path, not its identity/task checks. Fields:
`binding` (gateway fingerprint, peer, session-key digest, task), `initial_handle`,
`adopted` (request/handle or null), `history` (initial and explicitly adopted
handles), `requests` (caller IDs mapped to person/scope/request ID or null), and
`operations` (IDs mapped to kind/handle and optional approval ID). Raw handles
stay in this private local state. The session key remains in the identity file.

There is no pre-versioned access-file format: an absent file creates schema 1;
unsupported versions, malformed state, foreign bindings, public files and
symlinks are refused. JSON is atomically replaced with mode 0600 after file sync,
then the parent directory is synced on POSIX. Failed writes disable the current
session until restart. An owner-only sibling `.lock` file carries a nonblocking
exclusive kernel lock for the process lifetime; keep its inode after release.
No caller may remove the lock file to bypass a live writer. POSIX behavior is
tested in WSL. Native Windows is not supported: as for identity files, the
owner-only mode check refuses its files, and the lock is POSIX `flock` only.

The person helper adds `request-root --scope FILE --idem ID` for the person's own
exact request and `invite-client --grant ROOT --name PEER --expires-in SECONDS
--idem ID`. The latter uses `root.mine` to select an owned live root, then
`agent.invite` with empty operations, objects, recipients, endpoints, accounts,
writes and pins. Existing `derive`, narrowing, invitation expiry and enrollment
checks still apply. No implicit bootstrap authority or new person-signing rule.

Existing one-use enrollment is unchanged. Lost enrollment replies, missing local
intent from a stateless client and lost/deleted access state are not silently
reconstructed. Stop older clients and inspect unfinished work before moving them;
do not discard state to get fresh authority. Full recoverable provisioning is X02,
and Bosun adoption is W05, in the shared project register.

## Owner-signed account changes (D28/D30, step 37)

The service advertises `account_changes` after signed-mode cutover, including when
caps are later removed. These handle-free operations require an authenticated,
enrolled person. Agents receive `not_a_person`; a person can manage only their
own `owner/label` names. Missing and foreign requests both return `unknown_change`.

| Operation | Arguments | Result |
|---|---|---|
| `account.prepare` | `{action: "add" | "rotate" | "adopt" | "revoke", name, idem, params?: {}, credential?: null}` | `{request, owner, name, action, status}`; never a usable credential |
| `account.pending` | `{}` | `{pending: [{request, op: "account.<action>", requested_by: [source], expires_in}]}`; owner only |
| `account.show` | `{request}` | Status fields plus `fingerprint, display`; no secret, input MAC, cipher or signature proof |
| `account.status` | `{request}` | `{request, owner, name, action, status}` |
| `account.decide` | `{request, approve, display_sha256, signature? | passkey?}` | `{request, status: "approved" | "declined", account}` |
| `account.mine` | `{}` | `{accounts: [...]}`; own nonsecret account views, without operator health annotations |

HTTP add params are `{kind?: "http", config: {origin}, header, idempotent?: false,
window?: null}` and credential is a nonempty string. Mail add params are
`{kind: "mail", config: <public SMTP/IMAP configuration>}` with credential exactly
`{username,password}`; evidence mailbox is required. Rotation params allow HTTP
`idempotent`/`window` only; omission preserves existing values. Mail rotation
supplies the same credential pair and empty params. Adopt/revoke use empty params
and no credential. Origin/server/from/evidence settings stay fixed after creation.

Requests expire after 300 seconds. The operation ID is 1–200 characters, separate
per operator or authenticated person. Exact retries return the original status,
even after consumption; changed input is `replay_mismatch`. Secret input comparison
uses a data-key-derived HMAC, never an unkeyed password digest. Pending encrypted
credentials are separate from active credential versions and cannot authenticate.

The gateway builds the exact escaped display and fingerprint. Signatures use
`b"purser-account-v1\n" + compact_json([request, fingerprint, display_sha256,
"approve" | "decline"])` (the prefix ends with one newline byte). Passkeys sign its
SHA-256 through the existing WebAuthn verifier. This domain is distinct from root,
effect and person-action signatures. Only an active owner device may decide.

Before activation, account revision, full public state, credential version and
revocation must still match, and the sealed bytes must match the signed cipher
commitment. Every audited account mutation advances its revision, so a repeated
emergency stop invalidates prior changes even if already revoked. Changed state
is `account_changed`; changed cipher is `credential_changed`; used/expired
requests are `change_used`/`change_expired`. Clock certainty and audit room are
required. Installation, account mutation, legacy-mail retirement, public proof,
audit and consumed decision commit in one transaction. Failure changes none of
these. Adopt/revoke/decline need no unwrapped key; add/rotate require it. Retired
versions remain available only for reply redaction. No grant or budget is changed.

Operator `account.add`, `account.import-mail`, `account.rotate` for person accounts
prepare this request in signed mode; optional `idem` supports exact retries.
Mail input is read inside Purser from an owner-only file, retained, and only the
ciphertext is needed for approval. `account.adopt {name, idem?}` stages ownership
confirmation. Operator `account.revoke` remains immediate and records
`account.emergency-revoke` with `emergency: true`; owners can instead sign revoke.
Service account administration remains direct and CLI-only. Without cutover,
person add/import/rotate are interim operator actions; adopt/prepare refuse with
`account_changes_disabled`. The operator pane only observes these requests in
Approvals; its JSON never includes staged cipher, input MAC or signature proof.

Controls: `account_change_unsigned`, `account_change_wrong_owner`,
`account_change_unbound_display`, `account_change_stale`, `account_change_reusable`,
`account_change_expiry`, `account_change_unbound_cipher`, `account_change_nonatomic`,
`account_change_open`, `account_change_public_input`, `account_change_early_install`,
`operator_unsigned_person_accounts`; existing `locker_plaintext` covers staging.

## Person-helper notifications and PC approvals (step 38)

This step adds no gateway wire operation or stored schema. The person helper's
background monitor uses only `device.list`, `hello`, `root.mine`,
`approval.pending`, `root.pending` and `account.pending`. It refreshes live owner
handles, deduplicates request IDs, and checks recoveries independently of whether
an effect grant is live. Polling never signs or decides a request.

Polling runs every four seconds while `run` is active, independent of the browser.
New pending work submits one generic macOS notice; recovery warnings take
priority and reappear on each helper start. There is no persisted notification
acknowledgment or gateway schema change. Failed submissions retain the unseen set
and retry after 30 seconds. Failed/malformed gateway results keep last-known
counts, mark them stale, and do not clear known requests or recovery warnings.
The native adapter passes text as arguments to constant AppleScript, with no
shell. It reports `submitted`, `failed` or `unsupported`; submitted is not proof
of OS delivery. Non-Mac platforms keep terminal/page warnings.
An authoritative `denied: expired|revoked` drops that legacy handle from the
in-memory cache, avoiding repeated denial records. Unavailability or an uncertain
clock never drops it. No stored grant or identity is changed.

Local `GET /notices` returns `{stale, pending, recoveries, delivery, message}`
without IDs, request text or credentials. The page polls this separately, so a
recovery/outage banner cannot replace the exact display during authentication.
Host must be `localhost:<actual port>`; POST Origin must match its `http` origin.
Foreign requests get 403. The page forbids framing, external scripts/connections,
form submissions and base-URL changes; data uses text nodes. Normal operation
stays on `http://localhost:8790`, bound to 127.0.0.1.
If display retrieval fails, the page offers no approval control and the helper
discards that request's old signing context. It must be loaded successfully again.

Enrollment offers browser choice (no attachment restriction), local device
(`platform`), or phone (`cross-platform`). Assertion requests in phone mode hint
`hybrid` and restrict the enrolled descriptor's transport to `hybrid`. Other modes
leave transport selection to the browser. User verification remains `required`,
ES256 and the enrolled credential ID remain fixed, and the existing SHA-256
challenges, localhost relying party/origin, exact display domains, TLS pin and
device-pairing/recovery rules do not change. The browser/OS owns the QR flow;
Purser neither generates a QR code nor accesses iCloud credentials or keychain.
Synced passkeys follow their provider's custody/recovery; this is not hardware
attestation. Actual Windows/iPhone localhost QR behavior needs a hardware check.

Helper test controls: `notice_private`, `notice_script_data`, `notice_repeat`,
`notice_ack_failure`, `notice_ignore_recovery`, `notice_partial`,
`notice_keep_dead_handles`,
`device_any_host`, `device_any_origin`, `device_framed`, `device_stale_display`. These affect only helper
builds; no gateway authority check is disabled.

## The mail tool

Agents never supply a raw message. The broker composes it from the structured fields, so the recipients it authorized are the only ones the message can reach. A `raw` field is rejected as `unknown_field`.

- **Addresses** follow a strict grammar, and anything ambiguous is `malformed`/`ambiguous_address`:
  - ASCII only, either a bare address or `Name <address>`;
  - no `@`, quotes, or angle brackets in the display name;
  - no `%` or `!` routing, no quoted local parts, no IP literals, no trailing dot, at least two domain labels.
- **Canonical form** lowercases the whole address. Grant recipients are compared in the same form; a grant entry that isn't a valid address authorizes no mail.
- **CR, LF, or NUL** in any address or the subject is `malformed`/`header_injection`.
- **Every recipient** in `to`, `cc`, and `bcc` must be in the grant's recipients, or the request is `out_of_scope`.
- **Attachments** must be in scope and are pinned to an exact version at admission. If `version` is omitted, the latest at admission is used. The message carries that version even if the object changes before commit.
- **Bcc** exists only in the envelope. The message has no Bcc header; the journal still records the Bcc recipients.
- **Message-ID** is `<decision-id@sender-domain>` without evidence, using the selected sender's domain; with evidence it includes the random part below.
- **Before handoff**, the broker reads the composed message back with a standard mail parser. Its recipient headers must name exactly To and Cc, with no Bcc or Resent headers. If they don't, the send is cancelled (`compose_mismatch`) and its reservation released. Any other failure while composing is also a cancellation (`prepare_failed`). A failure *during* handoff is `uncertain`.
- **Receipt and evidence (D26), through a mail server only.** The server's reply to the message is the receipt, journaled as `mail_answer` (`{"receipt": "250 …"}`, up to 500 characters) beside an `accepted` outcome. The authentication username/password sent are redacted before the receipt is truncated. When the mail config names an IMAP server:
  - the envelope gains one recipient, the configured sender itself (the **evidence copy**). It's never in the headers, never an agent's choice, and doesn't count toward the grant's recipients or cap;
  - the `Message-ID` is `<decision.R@domain>`, where `R` is 32 random hex digits; nothing an agent can read carries it before handoff;
  - the composed message and its `Message-ID` are stored durably before handoff;
  - the approval text for `mail.send` gains a line, `Evidence: a copy also goes to ADDRESS`, after `Attachments`.
- **Budget:** one unit per message, whatever the number of recipients (D14). A grant may set `max_recipients`, the most distinct recipients one message may have; exceeding it is `denied`/`too_many_recipients`. `handle.derive` and `issue_root` take an optional `max_recipients`. A child can only lower it and inherits it if unset.

## The HTTP tool

A grant's `endpoints` are strings of the form `METHOD scheme://host[:port]/path`, for example `POST https://api.example.com/v1/invoices`. `issue_root`, `handle.derive`, and `agent.invite` take an optional `endpoints` list, and `handle.describe` shows it.

- **Scope.** A request is in scope if its method, scheme, host, and port equal an endpoint's, and its path is the endpoint's path or lies under it at a segment boundary. `/v1/invoices` covers `/v1/invoices/7`, not `/v1/invoices-admin`. A derived grant's endpoints must each lie under one of its parent's (`not_narrower`). Out of scope is `denied`/`out_of_scope`.
- **URLs** are parsed strictly. Anything else is `malformed`:
  - absolute `http` or `https`, ASCII only;
  - no user or password, no fragment, no backslash (`bad_url`);
  - no `.`, `..`, or empty path segments, and no percent-encoded `.`, `/`, or `\` (`bad_path`);
  - plain `http` only to `127.0.0.1` or `localhost` (`plaintext_not_loopback`).
- **Headers.** An agent may send only `Content-Type` and `Accept` (`header_not_allowed`), with no control characters (`header_injection`). The gateway adds the selected account's credential, stored through account administration (`http.credential` remains a legacy-service compatibility command); the agent never sees it. It also adds `Idempotency-Key: purser-<instance>-<decision ID>`. The instance is 16 random hex digits made once per state database, so two gateways (a test and a service, or a reset state directory) never send the same key to one account (D29).
- **Commit path.** The same as a send:
  - one unit from every pool;
  - a durable intent;
  - a final check before handoff;
  - and an operation ID that returns the first response again, or `replay_mismatch` for a different request.
- **Outcomes.**
  - A refused connection is `failed`, and its reservation released: nothing was sent.
  - Any HTTP response is `accepted` (delivered), and the response goes back to the agent. Its `service` field says what the service said: `succeeded` (2xx), `redirected` (3xx), `refused` (4xx), or `failed` (5xx). **`accepted` is not success.** The answer is journaled as `http_answer` beside the outcome, so `status.get` shows both.
  - No response is `uncertain`, and the reservation is kept.
- **The response** carries the status, `Content-Type`, `Location`, and `Retry-After`, and the body up to 64,000 bytes. The credential is replaced with `[redacted]`, as is each part of it 8 characters or longer (the token in `Bearer <token>`). Redaction uses the credential that request carried, even if the operator has replaced it since, and runs before the body is cut to its limit, so a credential crossing the limit is removed whole. **Redirects are never followed:** the agent sees the 3xx and its `Location`.
- **Reconciling** an uncertain request resends it with the same `Idempotency-Key`, and only using its original HTTP account marked `idempotent`. Elsewhere a resend could act twice, so it stays uncertain. **A resend needs live authority (D24):** every grant the original needed (for an approved request, the requester's too) must still be live, on a certain clock. Otherwise nothing is resent and the request stays uncertain with its reservation. **A resend also needs the current envelope (D31-C1, step 46):** for a request under a signed root, the endpoint must still lie inside the envelope of the person who signed the acting grant's root (for an approved request, the approver's), checked before connecting and again after. Otherwise nothing is contacted or sent, and the request stays uncertain with its reservation. **Nor after the account's idempotency window (D29):** an HTTP account may carry `window` seconds (Stripe: 86400). A resend happens only while the time since the original send, by the clock's larger estimate, is less than the window. The send time is recorded with the request before handoff; with no recorded time, nothing is resent. An uncertain request is settled at most once, even by concurrent reconcilers.
- **Deadlines.** Setting up (connect, TLS) and sending plus the whole reply each have a deadline of the HTTP timeout; at it the gateway shuts the connection. Missing the first is `failed`, the second `uncertain`. Mail is the same with the mail server's timeout, setup including login, sender, and recipients.
- **Connecting comes before the final check.** The gateway opens the connection (and TLS) without holding its lock, then runs the final check, then sends the request. Authority that ends while connecting stops the request, and a slow server doesn't hold up other requests. A connection that fails is `failed`: nothing was sent. Mail does the same: connecting, TLS, login, sender, and recipients come first; `DATA` and the message follow the final check.
- **A mail is uploaded before its last check (step 62).** After the final check, the gateway sends `DATA` and all of the message but its closing `.`, again without its lock, so a server slow to take a large attachment holds up nothing else. A message without its `.` isn't submitted (RFC 5321 §4.1.1.10). The final check then runs again, and only then does the `.` go out. If authority ended meanwhile, the connection is closed, the agent gets the denial, and the send is recorded `uncertain` with that reason and keeps its reservation: the mail was stopped, but only the server could say it dropped the part it had. A server that refuses `DATA` is `failed`; a connection lost partway is `uncertain`. An HTTP request is still written under the lock, bounded by the HTTP timeout.
- **Approvals.** `http.send` is approvable like the other effects. The request must hold `http`, and the approver's grant or, under a root they signed, their envelope must cover the endpoint.

## The approval step

An agent that needs one effect outside its grant (a mail, a plain send, or a write) can ask for it. The approval is a one-time discharge for that exact effect (review 62). **The requester must already hold the operation** (`send` or `write`): an approval widens what an operation reaches, never which operations a task has. Only those three single effects are approvable; anything else is `not_approvable`.

1. **Request.** The agent sends `approval.request` with the mail's fields. The gateway interprets and pins it exactly as it would send it (normalized recipients, attachments at exact versions) and records a pending approval. The approval expires after 300 seconds of elapsed time. Under a signed root, a request that nobody above the requester could approve is refused now (`out_of_scope`, the same for an unknown document and someone else's, or `typed_operation_required`), and nothing waits on the person.
2. **Decision.** Only a peer registered as a person's surface (`human.register`) **and** holding an ancestor of the requester's grant can see (`approval.show`) or decide (`approval.decide`). A person can approve what their own grant could do. **Under a root they signed themselves (D19-C1, step 67)** they can also approve what they could sign for now: recipients and endpoints within their envelope, and a change to a document they own or hold a live `write` share of. A document the root names keeps its recorded basis. The account and attachments must still lie within the grant, and a raw request to an endpoint a typed operation covers is `typed_operation_required`. These are checked again at commit, and for sends again before handoff. An agent never approves, even its own delegate's request.
3. **Use.** The agent repeats the effect (`mail.send`, `dispatch.send`, or `obj.write`) with `"approval": id` and the same fields. The gateway refuses it (`approval_mismatch`) unless it's the requester's own grant, the same operation, **and** exactly the approved effect: recipients, content, attachment versions, or the object, expected version, and data. Every kind of effect has its own fingerprint prefix, so no two kinds can share one. `approval.show` gives the person a preview of the exact content; content over 4,000 bytes is marked incomplete, with its size and SHA-256. The approver's grant authorizes and pays for the send. The effect also counts against every pool on the requester's grant (D23), so approvals can't take a requester past its own limits; a pool on both grants is charged once, and if any has no room the effect is `budget_exhausted` and the approval stays unused. The record names both the approver and the requesting chain.
4. **Single use.** The approval is marked used inside the commit transaction, so racing uses send once. A retry with the same operation ID returns the original status. Both the approver's and the requester's grants must stay live through commit and handoff; revoking either stops the send.

**Signed decisions.** Every `approval.decide` carries `signature`: the person's Ed25519 signature, in base64, over

```
purser-approval-v1
["<approval>","<op>","<fingerprint>","<display_sha256>","approve"|"decline"]
```

That's the prefix, one newline, then the array, with no trailing newline. For an effect outside the approver's own signed root, `display` has one more line after `Asked by`: `This is outside what you gave this agent. Approving allows it once and changes nothing else.` `display_sha256` is the SHA-256 of the exact `display` text the person's device showed, and the decision carries it too. The gateway refuses a decision (`display_mismatch`) unless it equals the fingerprint of the gateway's own description of the recorded request. So a surface that shows the person something else can't win an approval. For a write, `preview.diff` is a unified diff against the version being replaced, when both versions are text of 20,000 bytes or less.

That's a JSON array with no spaces, so no field can run into the next. The fingerprint comes from `approval.show`. The gateway verifies it against that person's registered key before changing anything. A missing, forged, or reused signature is `bad_signature`, and the approval stays pending. A person registered without a key can look but not decide.

**Passkey decisions.** A person enrolled with a passkey (by pairing, below) sends `passkey` instead of `signature`: `{"client_data_json", "authenticator_data", "signature"}`, each base64, exactly as the browser's `navigator.credentials.get` returns them. The challenge is the SHA-256 of the approval message above. The gateway requires type `webauthn.get`, that challenge, the enrolled origin, not cross-origin, the enrolled relying party's hash, the user-present and user-verified flags, and an ES256 signature over `authenticator_data || SHA-256(client_data_json)` with the enrolled key. Anything else is `bad_signature`. A passkey person can't decide with an Ed25519 signature, or the reverse.

Reasons: `unknown_approval`, `not_a_person`, `bad_signature`, `not_delegator`, `approval_mismatch`, `not_approved` (pending, declined, or already used), `approval_expired`, `approval_closed` (deciding twice).

## Pairing a person's device

A window opens one of two ways (D20):

- **The operator** calls `pair.open` (control channel). For a person's **first** key it opens at once. For anyone who has ever had a key, it's **recovery**: the first call starts a 72-hour wait (elapsed time) and returns `{"status": "waiting", "recovery", "ready_in"}` with no code. The person's devices see it in `device.list` and any of them can cancel it. Once the wait has passed, `pair.open` returns `{"status": "ready", ...}` with a code; a ready recovery stays usable for 24 hours. On an uncertain clock it reports `clock_uncertain` and opens nothing.
- **One of the person's active devices** signs a `pair` action (below) and gets the code itself. No wait. This window lasts up to 600 seconds (the operator's, 300), and whatever it adds is **pending** until the person confirms it (D33-C1, below). With a portal configured, the code can also be redeemed there (see the portal's `/api/enroll`).

Within a window, a device connects to the remote port, reads the challenge frame, and sends one frame instead of a signed request:

```
{"pair": {"code", "session_key", "credential_id", "public_key", "rp_id", "origin"}}
```

`session_key` is the device's Ed25519 public key (32 bytes, base64); `public_key` is the passkey's P-256 SubjectPublicKeyInfo (DER, base64, as `getPublicKey()` returns it). `rp_id` must be `localhost` and `origin` `http://localhost:<port>`. Everything is checked before the code, so a malformed frame (`malformed`/`schema`) doesn't use it up. Then the code: no open window or an expired one is `denied`/`no_pairing_window`; a wrong code is `denied`/`wrong_code`, and five close the window. A right code closes the window too. The enrollment is then checked once more against what opened the window: a recovery cancelled or used meanwhile is `denied`/`recovery_closed`, and a device removed meanwhile is `denied`/`device_revoked`. If it holds, the gateway adds the device, with its own session key and passkey, and returns `{"paired": peer, "device": id, "status", "fingerprint", "handles": [{"handle", ...bounds}]}`: that person's live root grants, and the device key's fingerprint (below). Under a window a person's own device opened, `status` is `"pending"` and `handles` is empty: the device can't speak for the person until a `confirm_device` action; afterwards it asks for its handles with `root.mine`. Under the operator's windows `status` is `"active"`. From then on the device speaks as that person with signed requests. A person can have several devices; each decides with its own passkey.

## Recoverable commands

Every mutating operation can be found again by its ID, and only by the lineage that made it. `hello` lists these as `features`: `object_views`, `write_idem`, `requester_pools`, `send_decision`, `status_by_idem`, `command_idem`, `invite_reissue`, `approval_status`, `read_attribution`, `http_service_outcome`, `effect_seconds`, `lineage_view`, `accounts`.

- **Decisions in replies:** `dispatch.send`, `mail.send`, and `http.send` return `"decision"`, the same on a repeat with the same `idem`. `obj.write` returns `{"version", "decision"}`.
- **Issuance IDs:** `handle.derive`, `agent.invite`, and `approval.request` take an optional `idem`, scoped to the root lineage and bound to the issuing grant and every argument. A repeat returns the original result; anything else is `conflict`/`replay_mismatch`. A repeated `agent.invite` returns `"code": null`, because codes are stored only as hashes: use `agent.invite_reissue`.
- **Lookup:** `status.get {"idem"}` (above).
- **Attribution:** `obj.read` returns `"written_by": {"decision", "peer"}`, or `null` for an operator-created version. An approved write names the requester. The delegation chain isn't included.

## Inviting a remote agent

A holder of `derive` can bring in an agent that runs on another machine without the operator:

1. **Invite.** `agent.invite` names the agent's new peer name and the bounds of its grant. The bounds are checked as for `handle.derive` (`not_narrower`), with `expires_in` fixed from now. The name must not be in use by any peer, person, session, or pending invitation (`name_taken`), so an invitation can never take over an existing identity or the handles bound to it. The reply carries a single-use `code` (192 random bits, kept only as a hash), open for `invite_seconds` (default 600, at most 3600), and the gateway's certificate fingerprint.
2. **Hand over.** The launcher gives the agent the code and the fingerprint. The agent makes its own Ed25519 session key; the key never passes through the inviter.
3. **Enroll.** The agent connects over TLS, checks the certificate against the fingerprint, reads the challenge frame, and sends one frame:

   ```
   {"enroll": {"code", "session_key"}}
   ```

   The gateway checks, in order:
   - the frame's shape and a 32-byte key (`malformed`/`schema`);
   - the code (`unknown_invite`), still open (`invite_closed` once redeemed or withdrawn, except for the repeat below);
   - the clock is certain, and the invitation hasn't expired (`invite_expired`);
   - the name is still free (`name_taken`);
   - the inviting grant is still live (`revoked`, `expired`);
   - and still covers the bounds.

   **A repeat** (step 66): the reply can be lost. While the invitation's time and the inviting grant last, the same code with
   the same `session_key` gets the same answer again, as long as that key's session is still there. It makes nothing new and is
   journaled as `invite_repeated`. Any other key gets `invite_closed`, and so does an agent removed since. An agent must save its
   key before it sends the code to use this. Vulnerable control: `enroll_retry_any_key`.

   It then registers the session key under the name and creates the agent's grant as a child of the inviter's. It returns `{"enrolled": peer, "handle", ...bounds}`. From then on the agent signs requests as any remote session does.

The agent is an ordinary delegate: it shares the inviter's budget pools, and the inviter (or anyone above) can revoke its handle. Invitations, like everything else, survive a restart.

## A person's own devices

A person changes their devices by signing an action on one of their active devices. `person.challenge` returns a single-use `nonce` (valid 300 seconds) and a `display` text. The device signs, with its Ed25519 key or its passkey (as the SHA-256 challenge, like an approval):

```
purser-person-v1
["<peer>","<nonce>","<action>","<target>"]
```

| Action | Target | Effect |
|---|---|---|
| `pair` | `""` | Opens a pairing window (600 s) for this person and returns `{"code", "expires_in", "certificate_sha256", "portal"}` to the device that asked; `portal` is the portal's origin, or `null`. The helper shows `<portal>/#enroll=<code>` as a QR code |
| `revoke_all_roots` | the JSON list, sorted, compact, of root grant IDs | Revokes exactly those roots and every delegate under them; returns `{"revoked"}`. Every listed root must be the person's and live, the list non-empty and in that exact form (`unknown_root` otherwise). The display lists them and says only these are revoked (D33-C3) |
| `confirm_device` | a pending device ID | That device becomes active. It must be this person's, pending, and added less than 600 s ago (`unknown_device` otherwise). The display names it, its suggested label (untrusted), and its key fingerprint |
| `revoke_device` | a device ID | Its display warns when it is the person's last active device (adding another then needs recovery). That device stops: its session key, its connections (closed at once), and its key's decisions. Approvals it gave that haven't been used are voided. Returns `{"voided"}` |
| `replace_key` | a new Ed25519 public key (base64) | The signing device is retired and the new key added. Decided approvals stay valid |
| `cancel_recovery` | a recovery ID | Cancels it and closes its pairing window if one is open |
| `share_object` | canonical share JSON (D31) | Shares a document; returns `{"share"}`. See document owners and shares |
| `revoke_share` | a share ID | Revokes it and everything relying on it |
| `invite_agent` | the new agent's peer name | Connects an agent (D35-C2, step 56). The name must match the peer-name grammar (`malformed`/`schema`) and be free: no known peer and no pending invitation holds it (`denied`/`name_taken`), checked at the challenge and again at signing. Signing makes, in one transaction, a root of the person's own with `ops: ["derive"]` and nothing else (no objects, recipients, endpoints, accounts or writes, a pool of 0) that ends 600 s later, and under it a single-use invitation for 600 s with zero operations, its grant ending with that root. Returns `{"invitation": {"invite", "code", "peer", "expires_in", "root", "certificate_sha256"}}` to the signer only; the code is stored as a hash. The agent enrolls with `agent.enroll` as for any invitation, then asks for its scope with `root.request`. Revoking the root (`revoke_root`) closes an unused invitation (`revoked` at enrollment). Journaled as `agent_root`, `invite` and `person_action`. Vulnerable controls: `invite_agent_authority` (the invitation carries `derive`), `invite_root_lingers` (the root lasts 7 days). **With a first access** (D36(5), step 66) the target is the JSON object `{"agent": NAME, "access": SCOPE}`, `SCOPE` as in `root.request`; the challenge returns its canonical form, which is what is signed. The scope is held to everything a request from the person would be (caps, envelope, ownership), at the challenge and again at signing, and summed up in the display. It grants nothing: it is kept with the invitation and returned in it as `access`, for the agent to ask for. Every invitation also names its `person` |
| `remove_agent` | the agent's peer name | Removes an agent this person admitted (D36(7), step 66): one with a session now, whose key redeemed an invitation under a root this person holds (`denied`/`unknown_agent` otherwise, at the challenge and again at signing). In one transaction its session is deleted, every live root this person signed for it is revoked, so is every other grant it holds under this person's roots, and its waiting requests to this person become `withdrawn`. Its open connections are then closed. What another person signed for it is left to them, unusable without a session. Held effects stay held. The name is free again; a new agent of that name gets nothing of the old one's: when an invitation is redeemed, every live grant an earlier holder of the name had is revoked, whoever signed it (journaled as `revoke` with `why: "name_reused"`; the other person's own root stays), and the name's older invitations stop counting, so only the latest admits it, even with the same key ([review 69](../docs/reviews/69-outside-review-of-step-66-2026-12-28.md)). Returns `{"ended": [grant, ...]}`; journaled as `revoke` for each and `person_action`. Vulnerable controls: `remove_any_agent`, `remove_keeps_session`, `remove_keeps_grants`, `reused_name_keeps_grants`, `old_invite_owns_agent` |

**Pending devices (D33-C1).** A device added under a person's own device's window is `pending`: it signs nothing, can't sign in to the portal, and its session key doesn't speak for the person. `device.list` shows it with `"fingerprint"` (the first 16 hex digits of SHA-256 of its key, upper case, in groups of four) and `"label"`; after 600 s it shows as `expired`. At every start the gateway marks any still-pending device `discarded` and journals `{"kind": "person_key", "event": "discarded"}`. Adding one journals `event: "pending"` with its fingerprint.

Reasons: `not_a_person`, `unknown_action` (no such nonce, or another person's), `bad_signature`, `action_used`, `action_expired`, `unknown_device`, `unknown_recovery`, and `malformed`/`schema` for a target of the wrong kind. The target is checked again when the action is carried out.

## Tool adapters

A tool's rendering can run in an untrusted, sandboxed process. Broker to adapter: `{"message_id", "request": {"to", "cc", "subject", "body"}, "attachments": [{"name", "data"}]}`, with no Bcc ever sent. Adapter to broker: `{"raw"}`.

The broker reads the result back in full: recipients, sender, subject, one body equal to the request, exactly the pinned attachments, only the expected headers, and no other parts. Anything else is `compose_mismatch`. An adapter that misses its deadline is `prepare_failed` and isn't used again. Either way, the send is cancelled before handoff and its budget released. The broker always delivers to its own envelope.

## Error codes

| `code` | `reason` values | Meaning |
|---|---|---|
| `denied` | `expired`, `revoked`, `restored` (the grant came from before a restore's fence, D35-C3), `out_of_scope`, `op_not_granted`, `budget_exhausted`, `wrong_peer`, `unknown_handle`, `unknown_peer`, `not_narrower`, `replay_mismatch`, `compose_mismatch`, `prepare_failed`, `too_many_recipients` | Authority check failed, or the effect was cancelled before handoff. No effect happened. An unknown object and an out-of-scope object both give `out_of_scope`, so denials don't reveal what exists |
| `conflict` | `version` | The object changed since the caller read it |
| `unavailable` | `journal_full`, `clock_uncertain` | Refused before any effect (T9, D7) |
| `malformed` | `frame`, `schema`, `unknown_field`, `ambiguous_address`, `header_injection`, `too_large` | Message rejected before any authority check |
| `version` | `unsupported` | Wrong `v` |

## Request handling

- The envelope may contain only `v`, `id`, `op`, `handle`, and `args`. Each operation's `args` have a fixed set of required and optional keys. Anything else is `malformed`/`unknown_field`, so a frame can't carry a claimed identity.
- A peer that stalls mid-frame for more than 2 seconds is disconnected.
- After three malformed frames, the connection is closed.
- `data` and `body` are standard base64. Invalid base64 is `malformed`/`schema`, and nothing is written.

## Control channel (harness to broker)

The broker is started with an inherited control socket (`--control-fd`) and the options `--root DIR`, `--vulns a,b`, `--ack-timeout SECONDS`, `--clock virtual|real`, `--http-timeout SECONDS` (default 5), `--advertise all|none|a,b,c`, and `--smtp-config FILE`. `--advertise` changes only what `hello` lists, never what the gateway does. It's for testing a client against what a more limited gateway would advertise; an unknown feature name stops startup. `--smtp-config` delivers mail through a real mail server instead of the test receiver: SMTP with STARTTLS required and the server's certificate checked, from the configured sender. The file (`host`, `port`, `username`, `password`, `from`, optional `ca_file`, `demo_to`, `imap_host`, `imap_port` (default 993), and `imap_folder` (default `INBOX`)) must be readable only by its owner. A refusal before the message is sent is `failed`; no reply after it is `uncertain`. SMTP can't be queried, so with no IMAP server configured it stays uncertain. With one, `reconcile` looks for the evidence copy (see "The mail tool"). Plain sends are refused. Tests use the virtual clock, which moves only on `clock.advance`. A gateway left running uses `real` (see "Elapsed time" below). The control channel is trusted test infrastructure. It stands in for the owner, the clock, and the test's ability to pause the broker.

Requests are `{"id", "op", "args"}`; replies are `{"re", "ok", "result" | "error"}`. Events are `{"event": "paused", "point", "peer", "target"}` and can arrive between replies.

| `op` | `args` | Effect |
|---|---|---|
| `peer.attach` | `{"peer": name}` | Then one byte carrying a socket via `SCM_RIGHTS`. That socket's frames are from `name`, permanently |
| `receiver.attach` | `{}` | Then one byte carrying the receiver's socket |
| `store.create` | `{"object", "data", "name"?}` | Fixture object, version 1 |
| `store.bind_name` | `{"name", "object"}` | Rebind a name, as when a path is replaced |
| `issue_root` | `{"holder", "ops", "objects"?, "recipients"?, "expires_in", "pools"?}` | Root handle, standing in for an owner-signed rule |
| `http.credential` | `{"origin", "header", "value", "idempotent"?, "window"?}` | Store the credential the gateway adds to requests for `origin` (`scheme://host[:port]`). `idempotent` says the origin honors `Idempotency-Key`, so an uncertain request may be resent; `window` (positive seconds, only with `idempotent`) says for how long after the first send (D29) |
| `revoke_grant` | `{"handle"}` | Trusted revocation |
| `clock.advance` | `{"seconds"}` | Elapsed virtual time, measured. Refused on a real clock |
| `clock.certain` | `{"certain"}` | Mark the clock trustworthy or not. A service refuses it; its operator uses `clock.confirm` |
| `clock.read` | `{}` | `{"now", "measured", "certain"}` |
| `pause.arm` | `{"point"}` | Pause the next request reaching that point: `write.admitted`, `write.intent`, `write.published`, `send.admitted`, `send.intent`, `send.connected`, `send.uploaded`, or `send.handed` |
| `resume` | `{}` | Release the most recent pause |
| `pool` | `{"pool"}` | `{"limit", "reserved", "spent"}` |
| `journal` | `{}` | All journal entries |
| `journal.room` | `{"entries"}` | Allow exactly this many more unprotected entries. Revocations and outcomes may still use the protected reserve |
| `recovered` | `{}` | What startup recovery resolved: `[{"decision", "status"}]` |
| `reconcile` | `{}` | Ask the receiver about every uncertain send and settle those it answers. For mail with an evidence copy: over IMAP with implicit TLS (certificate checked, then login), examine the folder read-only and search for the `Message-ID`. A copy whose From, To, Cc, Subject, and Message-ID headers each appear exactly as sent, with the same body and attachments, settles the send `accepted` (outcome `evidence: "mailbox_copy"`). The provider's own added headers are ignored. No copy, only a differing copy, or no answer settles nothing. Mail is never resent |
| `adapter.attach` | `{"tool", "timeout"?}` | Then one byte carrying the socket of an untrusted, sandboxed renderer for that tool |
| `human.register` | `{"peer", "public_key"}` | Mark a peer as a person's surface, the only kind that can approve, and enroll their **first** Ed25519 public key (32 bytes, base64). For a person who has had a key, this fails: a new key comes from their device or from recovery (D20) |
| `human.revoke` | `{"peer"}` | All of a person's keys are lost: every device stops and its connections close, and approvals they granted that are still unused are voided. Returns `{"voided"}`. A new key after this is recovery |
| `session.register` | `{"peer", "public_key"}` | Register a remote session's Ed25519 public key |
| `session.revoke` | `{"peer"}` | Remove a remote session's key and close its connections |
| `pair.open` | `{"peer", "seconds"?}` | Enroll a device for a person. For a first key, or a recovery whose wait has passed, opens a pairing window: one at a time, 300 seconds (`seconds` may only shorten it), five tries, and returns `{"status", "code", "expires_in", "certificate_sha256"}`; the code is kept only as a hash. Otherwise starts or reports a recovery: `{"status": "waiting"\|"clock_uncertain", "recovery", "ready_in"?}` |
| `remote.port` | `{}` | The TCP port of the remote listener |
| `shutdown` | `{}` | Exit |

**While a request is paused, the broker keeps serving the control channel and every other peer, but not the paused peer.** This is how tests force an ordering such as admit, revoke, commit, or a second peer committing in the middle of the first one's request.

## Operator socket (service mode, D28)

`python3 -m purser.service --state DIR` runs the gateway on its own, with no control channel. Its settings come from `DIR/service.json` (`remote_host`, `remote_port`, `http_timeout`, `ack_timeout`, `smtp_config`, `settle_seconds`, `health_seconds`, `locker`, `root_request_caps`), and command-line options override them. Defaults: `0.0.0.0:8753`, a 30-second HTTP timeout, no mail server, settling every 60 seconds, and health checks every 300 (0 turns either off), and `locker: "tpm"`. Labs explicitly select `"file"`; plain Linux with a TPM selects `"linux-tpm"` (step 59,
D35-C5): the data key is sealed with `systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=
--name=purser-locker-data-key - -` and opened with `systemd-creds decrypt --name=purser-locker-data-key - -`,
the key never in an argument. On systemd 256 and later (step 60, D35-C6; `systemd-creds --version`, asked once)
both commands take `--user` and encryption asks for `--with-key=host+tpm2`, a user credential. On both paths the
credential's key type (its first 16 bytes) must include the TPM: `tpm2` types on 255, the scoped `host+tpm2` types
on 256+. Any failure, a credential without the TPM, an unreadable version, or a Locker made by another backend
leaves it locked
(`locker_locked`), never falling back. Vulnerable controls: `linux_tpm_any_key` (`--with-key=auto`),
`linux_tpm_unnamed` (no name). See [Locker operations](locker/README.md). A previously imported mail account does not need its source file on restart.

**In the background (phase 3):**
- **Settling:** at start and every `settle_seconds`, the service runs `reconcile` as the operator's command does.
- **Health:** at start and every `health_seconds`, it checks each account without an effect; locked/revoked credentials report failure without authenticating.
  - The mail server: STARTTLS with the certificate checked, login, quit; never `MAIL`.
  - The IMAP mailbox: TLS, login, `EXAMINE`, logout.
  - Each HTTP account: TCP and, for https, a checked TLS handshake; no request.
- `status` gains `settling` (`every`, `last`, `settled`, `error`) and `health` (`every`, `checked`, and a `tools` map keyed by account name: HTTP `{ok, detail, seconds}`, mail `{ok, checks: {"mail server": check, "mailbox (IMAP)"?: check}}`; a credential failure is `{ok: false, detail: reason, seconds: 0}`). It always uses the real clock and TLS 1.3, with a certificate made once in `DIR/tls` and kept, so its SHA-256 pin doesn't change across restarts. One process per state directory, by an exclusive lock on `DIR/service.lock`. SIGTERM or SIGINT stops it: the operator socket is removed and connections close, and recovery on the next start resolves anything the stop interrupted.

The operator speaks on `DIR/operator.sock`, a Unix stream socket with mode 0600 in a 0700 directory. The kernel's peer credentials (`SO_PEERCRED`) must name the service's own user; anyone else's connection is closed without a reply. Frames are as on the wire: request `{"id", "op", "args"}`, reply `{"re", "ok": true, "result"}` or `{"re", "ok": false, "error": {"code", "reason"}}`. `code` is `refused` (`test_only`, `unknown_op`, `unknown_root`) or `failed` (the operator's request was wrong).

| `op` | `args` | Result |
|---|---|---|
| `status` | `{}` | `{"version", "state", "uptime", "certificate_sha256", "remote", "clock": {"certain"}, "features", "effect_seconds", "mail", "journal_entries", "schema", "locker", "legacy_mail_ignored"?, "settling", "health"}`. `legacy_mail_ignored` (step 40) lists `credential`, `config` or `retired` when `--smtp-config` differs from the stored `service/legacy-mail` account; the stored account stays in force and the difference is journaled (`account.legacy-config-ignored`, names only) |
| `store.create`, `store.bind_name` | as on the control channel; `store.create` takes `owner` (required after signed-root cutover) | Journaled as `operator`, with the object, name and owner, never the data |
| `object.assign_owners` | `{"owner", "objects"?}` | `{"owner", "objects": [assigned]}`. Unowned objects only (D31) |
| `object.list` | `{}` | Objects with owners and shares, never content (D31) |
| `http.credential` | as on the control channel | Journaled with the origin, header, `idempotent`, and `window`, never the value |
| `pair.open`, `session.revoke`, `reconcile`, `pool`, `clock.read`, `recovered`, `remote.port` | as on the control channel | |
| `clock.confirm` | `{}` | `{"confirmed", "certain": true}`. After a reboot, the operator says the machine's time is right (D7). It can only confirm: `confirmed` is false when there was nothing to confirm. Journaled as `operator` when it did |
| `root.issue` | as `issue_root` | `{"grant": id}`. **Interim only before configured signed-root cutover**; refused afterward. The handle never leaves the gateway |
| `root.list` | `{}` | `{"roots": [{"grant", "holder", "ops", "expires_in", "status", "pools", "accounts"}]}` |
| `root.invite` | `{"grant", "name", "ops", "expires_in", ...}` as `agent.invite` | The invitation, with `certificate_sha256` and `gateway_port`. The agent enrolls with its own key; the grant's holder is the inviter of record. Refused after signed-root cutover |
| `root.revoke` | `{"grant"}` | Revokes a root grant and everything under it; journaled as a `revoke` `by: "operator"` |
| `view.journal` | `{"after"?: seq, "limit"?: n}` | `{"entries": [{"seq", ...entry}], "last", "more"}`: entries after `after` (default 0), at most `limit` (default 200, up to 500) |
| `view.grants` | `{}` | `{"grants": [{"grant", "parent", "holder", "ops", "objects", "recipients", "max_recipients", "endpoints", "writes", "pins", "accounts", "expires_in", "status", "pools": {id: {"limit", "reserved", "spent"}}}]}`. `status` is `active`, `revoked`, `expired`, or `clock_uncertain`, along the grant's chain. Never a token |
| `view.effects` | `{}` | `{"effects": [{"decision", "idem", "status", "reservation", ...}]}`: sends (with `target` and `pools`) and writes (with `version`). The journal adds `kind`, `peer`, `op`, `grant`, `chain`, the mail's `to`/`cc`/`bcc`/`subject` or the request's `method`/`url`, the resolved `account` for HTTP/mail, and any `receipt`, `service`, `evidence`, `approval` |
| `view.approvals` | `{}` | `{"approvals": [{"approval", "requester", "op", "status", "approver", "decided_by", "expires_in", "request"}]}`. A pending approval past its window shows as `expired`, as `approval.status` answers it |
| `envelope.show` | `{"person"?}` | `{"signed_requests", "envelopes": {person: {"recipients", "endpoints"}}}` from the live, canonical caps (`signed_requests` is false with no `root_request_caps`); with `person`, `{"person", "envelope"}`, `envelope` null when they have none (step 61) |
| `envelope.change` | `{"person", "add": {"recipients"?, "endpoints"?}, "remove": {"recipients"?, "endpoints"?}}` | `{"person", "envelope", "added", "removed", "saved", "previous"}` (step 61). Refused, changing nothing, when the service has no `root_request_caps`, `service.json`'s caps differ from the live caps, the person is neither enrolled nor in an envelope, an entry is named twice, both added and removed, already present or absent, nothing changes, or the new caps fail the start-up checks. Otherwise `service.json` is replaced atomically (mode 0600, the old file kept as `service.json.prev`), then the live caps are swapped and an `operator` entry `envelope.change` is journaled |
| `view.agents` | `{}` | `{"sessions": [peer], "persons": [peer], "devices": [{"device", "person", "kind", "status", "added_by"}], "invites": [{"invite", "peer", "inviter", "status", "expires_in"}], "recoveries": [{"recovery", "person", "status", "ready_in"}]}`. Never a key or code hash |

**Account administration (operator socket only):**

| Operation | Arguments | Result |
|---|---|---|
| `account.add` (HTTP) | `{name, kind: "http", config: {origin}, credential, header, idempotent?, window?, policy?, budget?}` | `{account}`; person policy/budget must be absent; service policy and finite integer budget (0..9223372036854775807) required |
| `account.add` (mail) | `{name, kind: "mail", path, policy?, budget?}` | Reads an owner-only mail config inside Purser; same as import under the name's owner/label |
| `account.import-mail` | `{path, owner, label?: "icloud-mail", policy?, budget?}` | `{account, source_retained: true, interim}`; new mail accounts require IMAP evidence; source is not deleted |
| `account.rotate` | `{name, credential, idempotent?, window?}` | `{account, credential_version}`; mail credential is exactly `{username,password}`, HTTP a string; HTTP settings omitted retain current values (`window: null` clears it) |
| `account.revoke` | `{name}` | `{account, status: "revoked"}`; credential use refuses, held effects are never refunded |
| `account.policy` | `{name, policy, budget?}` | `{account}`; service only; new limit preserves held/spent counters |
| `account.list`, `view.accounts` | `{}` | `{accounts: [{name, owner, kind, config, policy, pool: {name,limit,reserved,spent} | null, credential_version, status, idempotent, window, legacy, actor, interim, health}]}` |

Account status is `available`, `locked`, `revoked` or `missing`. Public mail config
contains server/from/evidence fields, never username/password. Configuration is
fixed after creation. Every operator change is journaled with owner/actor/interim,
current version, policy, budget and nonsecret configuration. Person records are
interim operator actions before cutover; signed mode stages the owner requests
above. Account eligibility must already
hold for an approval requester; approvals retain their existing recipient/endpoint
widening, and never bypass account ownership, named scope or service policy. Migration 4 records legacy HTTP
provenance in the account without rewriting the old journal.

Legacy HTTP names are `service/legacy-http-<first 20 SHA256(origin) hex>`, policy
everyone/all methods at that origin's `/`, with the old idempotency settings.
Matt approved maximum pool 9223372036854775807 for these legacy accounts, and
`service/legacy-mail` for existing SMTP until matching owner import. Matching
host/port/from import retires that fallback policy and credential. Existing grants
are not widened; issue new roots/invites naming the imported account.

**Refused in service mode** (`test_only`, journaled as `operator_refused` with the op): `peer.attach`, `receiver.attach`, `adapter.attach`, `clock.advance`, `clock.certain`, `pause.arm`, `resume`, `journal`, `journal.room`, `issue_root`, `revoke_grant`, `human.register`, `human.revoke`, `session.register`, `shutdown`. Any other unknown op is `unknown_op`, also journaled.

`status` also gives `grants`, `roots`, `effects_held`, `approvals_pending`, and `denials`.

**Vulnerable controls** are for tests. Since step 62 no installed command has an option for them: tests start the service or `purser-admin` with one through `gateway/testsupport/lab_switches.py`. (The lab's own broker process, above, still takes `--vulns`; it isn't what a service runs.)

Service vulnerable controls: `operator_test_ops` (the socket accepts the test-only operations), `open_operator_socket` (mode 0666, and any user may speak), and `operator_reads_tokens` (the grants view includes tokens).

**The operator pane** (`purser-admin pane [--port 8760]`) serves these views over HTTP on 127.0.0.1 only:
- **Signing in:** the link printed at start is `http://localhost:PORT/#token=T`. The fragment is never sent to a server; the page keeps `T` in `sessionStorage` and sends `Authorization: Bearer T` with every `/api/...` request, or the answer is `401`. The page itself (`/`, `/app.js`, `/style.css`) holds no data and needs no token. **No cookie is used**, because cookies are scoped to a host name, not a port (step 32).
- **Host:** must be `localhost`, `127.0.0.1`, or `[::1]` with the pane's port, or the answer is `403`.
- **Paths:** `GET /`, `/app.js` and `/style.css` serve the page. `/api/status`, `/api/grants`, `/api/effects`, `/api/approvals`, `/api/agents`, `/api/accounts`, `/api/devices` and `/api/portal` return the views (the last two from `view.devices` and `view.portal`, D33-C4), and `/api/journal?after=N` the journal.
- **Actions (phase 3):** `POST /api/act/<action>` with a JSON object body (up to 4 KiB). It needs the token header, `Origin: http://<the Host>`, and `X-Purser-Pane: act`; otherwise `401` or `403`. Bad input is `400`, and an operator socket refusal is `409`.
  - `settle {}` gives `{"settled": [records]}`;
  - `pair {"person"}` gives the `pair.open` result;
  - `stop {"grant": id or "all", "confirm": "stop"}` gives `{"revoked": [ids]}`, active root grants only;
  - `revoke_session {"peer", "confirm": peer}` gives `{"revoked_session"}`;
  - `portal_signout {"person"?, "confirm": "sign out"}` gives `{"signed_out": n}`: ends every portal session, or one person's (D33-C4). It ends sessions only; people sign in again with their passkeys.

  Any other method or path gets `405`.
- **Headers:** every response has `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and a Content Security Policy allowing only the pane's own script and style.

Account management is CLI-only: the pane has no account actions. For exact
display in JavaScript, pane GET JSON encodes integers outside ±9007199254740991
as decimal strings, recursively, including journal budgets. The operator socket
retains JSON integers and the budget arithmetic remains SQLite/Python integers.

Pane vulnerable controls (tests only): `pane_no_token`, `pane_any_host`,
`pane_no_origin_check`, `pane_account_mutation`, `pane_rounded_budgets`, `pane_signout_unconfirmed`.

**`check`** (step 53), an operator-socket operation, read-only, never journaled: `{"service": "running",
"checks": [{"check", "status", "detail"}], "summary": {"ok", "warn", "fail"}}`. `status` is `ok`, `warn`
(works, but look) or `fail` (won't start, or unsafe as configured). It covers the state directory's and
`service.json`'s modes, the Locker backend, the gateway and portal certificates (readable, key matches,
the portal's names its host, expiry: warning within 30 and 14 days), signed or interim mode, lab push
settings on a TPM service, the schema, the clock, the Locker, held effects, people without an active
device, missing envelopes, unowned documents in signed mode, mapped directories that are gone, account
health from the last check, the agents' listener and the portal listener (each running in its sandbox) and notices. It never reads a credential, key, token or
document. `purser-admin check [--json]` asks the service, or without one reads the state directory as it
is (settings, file modes, certificates, the schema opened read-only, people and mounts), with the
service's own checks marked skipped. It exits 1 if anything fails.

<a id="purser-admin-init"></a>**`purser-admin init`** (step 54, D35(2)) is a command-line tool, not an operator-socket operation; it
needs no service and refuses a state directory that has `service.json` or `broker.db`. `--answers FILE` takes
JSON with exactly these keys:

- `locker` (required): `"tpm"` (WSL with Purser's Windows TPM helper only), `"linux-tpm"` (step 59:
  a TPM, and before systemd 256 `/dev/tpmrm0` openable by this user; step 60: and `systemd-analyze has-tpm2` not saying no) or `"file"` (lab);
- `root_request_caps` (required): as in `service.json`, checked by the service's own rule; never defaulted;
- `remote_host`: `"0.0.0.0"` (default) or `"127.0.0.1"`; `remote_port`: default 8753;
- `portal`: `{"origin", "cert", "key"}` or `{"lab": NAME}` (a `.test` name; a self-signed certificate is made
  at `STATE/portal-tls/`), each optionally with `listen` and `port` (default 8755);
- `mail_import`: `{"file", "owner"}`, a mail configuration to import after the first start. It is checked by
  metadata only (exists, regular file, the operator's, mode 0600) and never opened.

It writes `service.json` (`locker`, `remote_host`, `remote_port`, `root_request_caps`, and `portal` if given)
only if the offline `check` of a staged copy has no failure. `--json` prints `{"written", "config",
"prerequisites", "checks", "notes", "fixes", "next"}`, or on refusal `{"error", "prerequisites", "fixes"}`
with exit 1. `prerequisites` and `checks` items are `{"check", "status", "detail", "fix"?}`; `fixes` are
commands for the operator to run, never run by `init`. The only commands `init` runs are `loginctl show-user`,
`tailscale status --json`, `systemd-analyze has-tpm2` and `systemd-creds --version`.

Init vulnerable controls (tests only): `init_overwrites_state`, `init_loose_modes`, `init_runs_fix_commands`,
`init_reads_secret_files`, `init_skips_validation`.

<a id="purser-admin-setup"></a>**`purser-admin setup`** (step 64, D36) is an interactive command-line tool, started by `gateway/service/setup.sh`. It lists
the system changes the machine needs (`show` prints the exact commands), runs exactly those on one `yes`, asks about the time if the
machine restarted since Purser first ran (`clock.confirm`), asks three questions, writes `service.json` through `init`'s
own checks, installs and starts the user unit, runs `person add`, offers `mount add` and `account import-mail`, and ends with
`check`. It keeps its answers in `STATE/setup.json` (0600: `person`, `recipients`, `settings`, `confirmed`; no secret), and refuses a
state directory holding `service.json` or `broker.db` without that file. Exit 0 means a finished setup whose `check` has no failure;
1 means it stopped and can be run again.

Setup vulnerable controls (tests only): `setup_changes_without_yes`, `setup_file_without_tpm`, `setup_adopts_existing`,
`setup_keeps_mail_file`, `clock_confirmed_without_yes` (also `purser-admin clock confirm`). Service controls: `any_network` (step 63), `clock_ignores_network` (D7-C2).

<a id="person-add"></a>**A person's first key, in the portal** (step 55, D35(3)), operator-socket operations:
- `person.add {"person", "recipients"?}` opens a **portal-only** pairing window for a person who has never had an
  active key, and gives `{"person", "code", "expires_in", "portal"}` (900 s since step 64; the helper's `pair.open` stays at 300). Refused: `already_enrolled`
  (a new key for them is recovery: `pair.open`, which starts one; `person.add` never does), `no_portal`.
  Only the portal's enroll page can use the code: the helper's pairing frame gets `wrong_code`, counted
  as one. With `recipients` (D36(4), step 66) it first gives the person an envelope of those addresses and no endpoints,
  checked, saved and journaled as `envelope.change` is, so a link never exists without the limits. The same list again changes
  nothing; a different one for someone who has an envelope is refused. Journals `{"kind": "operator", "action": "person.add", "person"}`, never the code.
- A key the portal's enroll page makes under any operator first-key window (this one or `pair.open`'s)
  is `pending`, with `confirm_by: "operator"` in the enroll answer, until the operator confirms it.
  It lapses after 600 s and is discarded at a restart, like any pending device. A device that was
  only ever pending or discarded doesn't make its person "enrolled": a first key never confirmed is
  no key, and the next attempt is still a first key.
- `person.pending {"person"}` gives `{"person", "enrolled", "pending": [{"device", "fingerprint", "label",
  "expires_in"}]}`: first keys the operator's windows added, still waiting; empty once the person
  has an active key.
- `person.confirm {"person", "device", "fingerprint"}` makes it active, only if it is such a key, the
  person still has no active key (`recovery_required` otherwise), and `fingerprint` is exactly the
  key's (`fingerprint_mismatch`). Gives `{"person", "device", "status": "active"}`; journals
  `person_key` `{"event": "enrolled", "added_by": "operator", "confirmed_by": "operator", "fingerprint"}`.
- `person.decline {"person", "device"}` discards it (`person_key` `discarded`, `why: "operator declined"`).
- `purser-admin person add NAME [--may-email LIST] [--json]` runs these. Someone enrolled is refused first. Unless the
  person has an envelope, it asks whom their agents may email (`--may-email` answers it; `--json` never asks). It prints `ORIGIN/#enroll=CODE` and a QR code
  of it, and the message to send the person (step 66), waits for a key made **with this link** (keys already waiting are ignored), shows its
  fingerprint, and asks `[y/N]`; yes confirms, anything else declines. Exit 0 only when confirmed.
  `person pending`, `person confirm PERSON DEVICE FINGERPRINT...` and `person decline` are the same
  steps by hand.

Vulnerable controls (tests only): broker `first_key_unconfirmed`, `first_key_any_fingerprint`.

<a id="snapshot"></a>**Snapshots and restores** (step 57, D35-C3):
- `snapshot {"path"}` (operator socket; `path` absolute, not existing, outside the state directory;
  its folder is made, 0700, if only that is missing (step 66): `exists`, `no_parent`, `inside_state`). Holding the broker's lock, the service
  writes SQLite's online backup of `broker.db` and copies the document store (`store/`, without
  `*.tmp` leftovers); then `service.json`, `tls/cert.pem`, `tls/key.pem` and, for the `file` Locker
  only, `locker.kek`. Files are 0600, directories 0700, each synced. Last comes `manifest.json`:
  `{"kind": "purser-snapshot", "format": 1, "schema", "created_utc", "elapsed", "locker", "state",
  "files": {path: sha256}}`. Gives `{"snapshot", "schema", "files", "locker", "manifest_sha256",
  "created_utc"}` and journals `{"kind": "operator", "action": "snapshot", "path", "manifest_sha256",
  "schema"}`. A failed snapshot removes its directory.
- `purser-admin restore DIR [--previous-lost] [--json]` is a command-line tool that runs with the
  service stopped; it never speaks to the operator socket. In order:
  1. The manifest must be well formed, name `broker.db` and `tls/`'s two files (and `locker.kek`
     exactly when the Locker is `file`), with relative paths only; the directory must hold exactly
     those files, regular, with those hashes (`changed`); its schema must not be newer than this
     Purser's (`newer_schema`). A `tpm` snapshot restores only to the state path it names (`other_state`).
  2. The state directory's `service.lock` must be free (`service_running`). If the current
     `broker.db` passes `quick_check`, `--previous-lost` is refused (`previous_readable`); if it
     doesn't, or there is no state, it is required (`previous_unreadable`).
  3. The current state is renamed to `STATE.before-restore-YYYYmmdd-HHMMSS` (never deleted), and the
     snapshot's files are copied into a new owner-only state directory, whose lock is held until the
     fence is in.
  4. **The fence**, one transaction on the restored database: every grant is revoked; approvals
     `pending` or `approved` become `voided`; invitations `pending` become `cancelled`; root requests
     and account changes `pending` become `expired`; unused person-action nonces are used; waiting
     recoveries are `cancelled` (`closed_by: "restore"`); pending devices are `discarded`. From the
     replaced database, when readable: each device `revoked`, `retired` or `discarded` there takes
     that status; an agent session missing there is deleted, and one with another key there takes
     that key; shares and Locker credentials revoked there are revoked; push subscriptions missing
     there are deleted. Then `meta.restore` = `{"epoch", "upto_gid", "snapshot_utc", "restored_utc",
     "previous_lost", "snapshot", "manifest_sha256", "aside"}` and a protected journal entry
     `{"kind": "restored", ...same, "ended": {table: count}}`.
  It prints what it did (`--json`: `{"restored", "from", "aside", "snapshot_utc", "previous_lost",
  "epoch", "ended"}`); exit 1 with the reason otherwise, having changed nothing.
- After a restore, a grant numbered up to `upto_gid` that is revoked is refused as `restored`;
  `handle.describe` and `grant_status` report the same. People, devices and agent sessions stay.
  The elapsed clock carries on from the snapshot under D7. Uncertain effects keep their budgets.
- Vulnerable controls (tests only): `snapshot_unlocked` (service), `restore_unchecked_manifest`,
  `restore_keeps_roots`, `restore_no_epoch`, `restore_forgets_revocations`.

<a id="upgrade"></a>**Upgrades** (step 58, D35-C4). `purser-admin upgrade TAG [--no-fetch] [--no-service]
[--json]` is a command-line tool; it uses the operator socket only for `status`, `check` and
`snapshot`. Refusals (exit 1, nothing changed): `bad_tag` (not `vN.N.N`), `unknown_tag` (not an
annotated tag), `local_changes` (tracked files differ), `unlisted` (not in `RELEASES.md` at that tag),
`downgrade` (its schema is older than the database's), `check_failed`, `still_running` (the service
didn't stop). `RELEASES.md` rows read `| vN.N.N | schema | protocol | ... |`. After a snapshot to
`~/.purser/snapshots/before-TAG-TIME` it runs `systemctl --user stop purser`, `git checkout --detach
TAG`, `systemctl --user start purser`, waits up to 60 s for `status` (stopping early when `systemctl
--user is-active purser` fails), and runs `check`. `--json` gives `{"upgraded": TAG | null, "from"
(the previous commit), "snapshot", "schema": {"before", "after"}}`, and on failure `"failed"`,
`"rolled_back"` (`"code"`, or null when the schema moved) and `"restore"` (the command to run). Exit 0
only when upgraded. Vulnerable controls (tests only): `upgrade_skips_check`,
`upgrade_without_snapshot`, `upgrade_dirty_tree`, `upgrade_allows_downgrade`, `upgrade_restores_itself`.

**The certificate timer** (step 58): `python3 -m purser.units cert-timer --state DIR --dir UNITDIR`
writes `purser-cert.service` (`Type=oneshot`, `ExecStart=/usr/bin/tailscale cert --cert-file CERT
--key-file KEY HOST`) and `purser-cert.timer` (`OnCalendar=daily`, `RandomizedDelaySec=1h`,
`Persistent=true`) when `service.json` has a portal; CERT and KEY must be absolute paths of
`[A-Za-z0-9._/@+-]` without `..`, HOST a dotted name, or nothing is written (exit 1).

**Beside the portal (D33-C4, step 51)**, operator-socket operations:
- `view.portal` gives `{"portal": null}` without a portal, else `{"portal": {"origin", "port", "listener": {"running", "restarts", "reason"}, "sessions": [{"person", "device", "signed_in_for", "idle"}], "push": {"available", "sent", "failed", "dropped", "subscriptions": [{"device", "person", "host"}]}}}`. Never a session token or its hash, and never a push endpoint beyond its host.
- `view.devices` gives `{"devices": [{"device", "person", "kind", "status", "added_by", "where"}]}`: every person's devices; `status` is `active`, `pending`, `expired` (pending past its time), `discarded`, `retired` or `revoked`; `where` is `portal` or `helper`. Never a key or a credential ID.
- `portal.signout {"person"?}` gives `{"signed_out": n}` and journals `{"kind": "operator", "action": "portal.signout", "person", "ended"}`. Without a portal it fails.

Service vulnerable controls for these views (tests only): `pane_shows_session_tokens`, `pane_shows_push_endpoints`, `pane_shows_device_keys`.

## The portal (service mode, D33)

With a `portal` entry in `service.json`, the service also serves a person's own
view over HTTPS (step 47; enrollment step 48, notices step 49, decisions and actions step 50):

```json
"portal": {"origin": "https://gateway.tail1234.ts.net:8755",
           "cert": "/path/cert.pem", "key": "/path/key.pem",
           "listen": "0.0.0.0", "port": 8755}
```

- **Configuration:** `origin` must be `https://` plus a lower-case host name (not an IP address)
  and an optional port, with no path, query, user or trailing slash; otherwise the service
  refuses to start. `listen` defaults to `0.0.0.0` and `port` to the origin's port (443 if
  none); `port` 0 picks a free port. The relying party ID is the origin's host name. TLS 1.3
  only. The certificate and key are reread within about a second of either file changing, so a renewed
  `tailscale cert` needs no restart; a half-written renewal keeps the last good pair.
- **Host and Origin:** every request's `Host` must equal the origin's host and port exactly
  (`403` otherwise). Every `POST` needs `Origin` equal to the configured origin and
  `X-Purser-Portal: 1` (`403` otherwise). JSON object bodies only, up to 8 KiB (`400`, `413`).
  Methods other than `GET` and `POST`, and unknown `POST` paths, get `405`.
- **The page:** `GET /`, `/app.js`, `/style.css`, `/manifest.webmanifest` and `/icon.svg`
  hold no data and need no session.
- **Signing in:**
  - `POST /api/signin/begin {}` gives `{"id", "challenge", "rp_id", "expires_in": 120}`.
    `challenge` is base64url of SHA-256(`purser-portal-signin-v1\n` || nonce), where `id` is
    base64url of the 32-byte random nonce. At most 256 challenges are outstanding; the
    oldest is dropped first.
  - The browser calls `navigator.credentials.get` with that challenge, `rpId`, and
    `userVerification: "required"`, and no `allowCredentials` (a discoverable passkey).
  - `POST /api/signin/finish {"id", "credential_id", "client_data_json",
    "authenticator_data", "signature"}`, all base64url, gives
    `{"token", "person", "device", "idle_seconds": 900}`, or `401 {"error": "signin_failed"}`
    for every kind of failure. The challenge is used up by the attempt, whether it holds or
    not, and expires after 120 s.
  - The assertion must come from an **active passkey device of a person, enrolled with
    exactly this relying party ID and origin**, and pass the same checks as an approval
    passkey (`webauthn.get`, the challenge, the origin, not cross-origin, the relying party
    hash, user present and verified, the signature). A device the helper paired on
    `localhost` never signs in. A success is journaled as `{"kind": "portal",
    "event": "signin", "peer", "device"}`; failures are not.
- **Sessions:** send `Authorization: Bearer <token>`; no cookie is set. The gateway keeps
  only SHA-256 of the token, in memory, at most 256 sessions. A session ends after 900 s
  without a request, after 8 hours in all, at `POST /api/signout`, at a service restart,
  and at its next request after its device is revoked or retired. Then `401
  {"error": "signed_out"}`.
- **Views** (`GET`, the session's own person only; no request names a person):
  - `/api/me`: `{"person", "device", "origin", "credential_id"}` (the session device's passkey credential),
    and `"restore": {"snapshot_utc"}` after a restore made with `--previous-lost` (step 57): the page then
    asks the person to remove again any device they had removed since that time.
  - `/api/pending`: `{"pending": [...]}`: approvals waiting under the person's live roots
    (`kind: "approval"`, with `approval`, `op`, `requested_by`, `expires_in`), undecided root
    requests (`kind: "root"`) and account changes (`kind: "account"`) addressed to them.
  - `/api/approval?id=ID`: `{"approval", "kind", "op", "requested_by", "expires_in",
    "status", "display"}`, where `display` is the gateway's exact text, as `approval.show`,
    `root.show` or `account.show` gives it. An ID that isn't waiting for this person is `404`.
  - `/api/grants`: `root.mine` without `handle`: no response carries a handle.
  - `/api/accounts`: `account.mine`. `/api/objects`: `object.mine`. `/api/devices`:
    `device.list`, with `current` marking the session's device.
- **Headers:** every response has `Cache-Control: no-store`, `nosniff`,
  `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000`,
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, and a
  Content Security Policy allowing only the portal's own script, style, images and manifest.
- **Limits:** at most 64 connections at once (more are closed before the handshake); 15 s
  to send a request.
- **Adding a device** (D33-C1, step 48), with a code from an open pairing window:
  - `POST /api/enroll/begin {}` gives `{"id", "challenge", "rp_id", "user_id", "expires_in"}`. The challenge is base64url of SHA-256(`purser-portal-enroll-v1\n` || nonce). A sign-in challenge never enrolls and an enroll challenge never signs in.
  - The page calls `navigator.credentials.create` with ES256, `residentKey: "required"`, `userVerification: "required"` and `attestation: "none"`, and shows the new key's fingerprint, computed from `getPublicKey()` on the device itself.
  - `POST /api/enroll/finish {"id", "code", "credential_id", "client_data_json", "authenticator_data", "label"?}` (base64url; `authenticator_data` from `getAuthenticatorData()`). The gateway checks the creation: `webauthn.create`, the challenge, the origin, not cross-origin, the relying party hash, user present and verified, an attached credential whose ID is `credential_id`, and an ES256 P-256 key; no attestation. A label is collapsed to single spaces and must be at most 40 printable characters. Only then is the code used up. Answers: `200 {"person", "device", "status", "fingerprint", "confirm_by"?}` (`confirm_by`, for a pending device: `"operator"` for a first key, `"you"` under the person's own device's window), or `400` with `{"error"}`: `malformed`, `label`, `passkey` (the code is kept), `code` (no window, expired, wrong, or used; five wrong codes close the window), or `refused` (what opened the window has ended, such as a revoked device).
  - The device is enrolled for the portal's relying party and origin, with no session key. Under a person's own device's window it is `pending` until `confirm_device`; under the operator's first-key window it is `pending` until `person.confirm` (step 55).
- **Deciding** (D33-C3, step 50; a session is needed, and the POST rules above):
  - `POST /api/decide/begin {"id", "approve": bool}` gives `{"id", "kind", "approve", "display",
    "display_sha256", "challenge", "credential_id"}` for an item in `/api/pending`: the gateway's full
    display text, its SHA-256 (hex), and as `challenge` base64url SHA-256 of the message the device
    helper would sign: `approval_message`, `root_message` or `account_message` (above) over that
    digest and choice. Anything else is `404 {"error": "not_waiting"}`. The page refuses to sign if
    the text it displayed doesn't hash to `display_sha256`, and keeps Approve disabled until the text
    has been scrolled to its end.
  - `POST /api/decide/finish {"id", "approve", "display_sha256", "client_data_json",
    "authenticator_data", "signature"}` (base64url). The assertion must come from **the session's own
    device** (`400 {"error": "bad_signature"}` otherwise, before the gateway's own check). Then
    `approval.decide`, `root.decide` or `account.decide` runs with that passkey; a refusal is `400
    {"error": reason}` with the gateway's reason. Success: `200 {"id", "kind", "status"}`.
- **Acting:**
  - `POST /api/action/begin {"action", "target"}` for `revoke_root`, `revoke_device`, `revoke_share`,
    `cancel_recovery`, `confirm_device`, `revoke_all_roots`, `pair` (target `""`; step 55) or
    `invite_agent` (target the agent's name, or with a first access, step 66) or
    `remove_agent` (step 66) (other
    actions are `400 {"error": "malformed"}`). It runs `person.challenge` and gives `{"nonce", "action", "target", "display",
    "challenge", "credential_id"}`, the challenge being base64url SHA-256 of `person_message`. For
    `revoke_all_roots` the portal sets the target itself: every live root the person holds.
  - `POST /api/action/finish {"nonce", "client_data_json", "authenticator_data", "signature"}`. Only
    the session's device that began the action can finish it (`404 {"error": "unknown_action"}`
    otherwise), with its own passkey (`bad_signature`). Then `person.act` runs. Success gives its
    result (`{"action", "target", "device", ...}`). For `pair` (**Add a device**, step 55) it also
    opens a 600 s window under that device's authority and gives `{"code", "expires_in", "link",
    "qr", "certificate_sha256"}`: `link` is `ORIGIN/#enroll=CODE`, `qr` its QR code as rows of `"1"`
    (dark) and `"0"`, and the code also works in the helper. What either adds is pending until a
    `confirm_device`. Nothing opens at `begin`. Portal vulnerable control: `portal_pair_unsigned`.
    For `invite_agent` (**Connect an agent**, step 56) the result's `invitation` also carries
    `address` and `gateway_port`: the agent listener's `remote_host:port`, with the portal origin's
    host name in place of a wildcard host (`0.0.0.0` or `::`), and an IPv6 host in brackets. This
    JSON is what `purser_agent.py enroll --invitation FILE` and `bosun signed --invitation` read.
    It is shown once; no view gives the code again. Since step 66 it also carries `connection`, the
    same as one string: `purser1.` and the base64url of the JSON `{"invite", "peer", "person", "code",
    "address", "certificate_sha256", "access"?}`. `purser_agent.py connect` reads it.
- **A first access** (step 66): `GET /api/connect` gives what the session's own person can pick one
  from: `{"available", "ops" (of `read`, `write`, `send`), "max_seconds", "max_emails", "recipients",
  "documents": [{"object", "level"}], "mail_accounts"}`, or `{"available": false}` with no
  `root_request_caps`. In `/api/pending` and `/api/approval`, a request from an agent this person
  connected with a first access has `first_access`: `"picked"` when it asks for exactly that, and
  `"different"` when it doesn't and the person has signed nothing for that agent yet. The page says
  so beside it. Vulnerable control: `first_access_unmarked`.
- **Agents** (step 56): `GET /api/agents` gives the session's own person's `{"invitations":
  [{"invite", "agent", "status", "expires_in"?}], "grants": [{"agent", "root", "request", "ops",
  "expires_in"}]}`. `invitations` are those under a root the person holds, oldest first; a pending
  one whose time or root has ended shows as `expired`, a used one as `redeemed`, or `removed` once
  that agent's session is gone (step 66). `grants` are the
  person's live roots that another peer requested and the person approved. Read-only, never a code
  or handle.
- **Getting started** (step 55): `GET /api/start` gives the session's own person's checklist,
  `{"person", "complete", "items": [...]}`, items in this order: `{"item": "devices", "done"
  (two or more active), "active", "pending"}`, `{"item": "notices", "done" (this device
  subscribed), "available"}`, `{"item": "envelope", "done" (an envelope is set), "recipients",
  "endpoints"}` (read-only), `{"item": "accounts", "done" (none waiting), "waiting"}`, and `{"item":
  "agent", "done" (some entry in `/api/agents` `grants`), "available": true}` (step 56). `complete` is the first four done. The page
  shows it above what is waiting until it is complete; it never blocks anything.
- **Notices** (D33-C2, step 49), Web Push to signed-in devices:
  - `GET /api/push` gives `{"available", "key", "subscribed"}`: whether the gateway can send
    (its VAPID key, kept in the Locker as `push:vapid`, can be read), that key as base64url
    (uncompressed P-256, the browser's `applicationServerKey`), and whether this session's
    device is subscribed.
  - `POST /api/push/subscribe {"endpoint", "p256dh", "auth"}` (a session is needed; keys
    base64url) stores one subscription for the session's device, replacing any earlier one.
    `endpoint` must be `https://` to a known push service: `push.apple.com`,
    `fcm.googleapis.com`, `updates.push.services.mozilla.com` or `notify.windows.com`, or a
    subdomain of one, on port 443, with no user, fragment or IP address. `p256dh` must be an
    uncompressed P-256 point and `auth` 16 bytes. Answers: `200 {"subscribed": true}`, `400
    {"error"}` with `malformed`, `endpoint`, `keys` or `refused` (the device isn't active), or
    `409 {"error": "unavailable"}`. Journaled: `{"kind": "push", "event": "subscribed", "peer",
    "device", "host"}`, never the endpoint.
  - `POST /api/push/unsubscribe {}` gives `{"unsubscribed": bool}` and journals `unsubscribed`.
  - **Sending:** every `push_interval` seconds (default 5) the service looks at what waits for
    each subscribed person: approvals under their live roots, undecided root requests, account
    changes, and recoveries. A device gets **"waiting"** when an item it hasn't been told of
    appears, at most once every 120 s and never twice for the same items. It gets **"recovery"**
    when a recovery starts, then every 6 hours while one waits. After a restart, anything still
    waiting is notified once. The message is `{"title": "Purser", "body", "kind"}` with the
    body `Something is waiting for you.` or `A recovery is waiting. Open Purser.`, padded with
    spaces to 160 bytes, as one aes128gcm record (RFC 8291, record size 4096). Headers:
    `Content-Encoding: aes128gcm`, `TTL: 86400`, `Urgency: normal` or `high` (recovery), and
    `Authorization: vapid t=<JWT>, k=<key>` (RFC 8292; ES256; `aud` is the endpoint's origin,
    `exp` 12 hours, `sub` the `push_contact`, by default the portal origin).
  - **Answers:** 2xx counts as sent. 404 or 410 ends the subscription (journaled `dropped`). 5xx,
    429, a timeout or a refused connection is tried 3 times in all, with backoff, then counted
    as failed. Any other answer, including a redirect, is a failure that isn't retried or
    followed. No answer changes authority.
  - **Only delivery counts** (step 52, review I1): what a device has been told (the items, the
    2-minute and 6-hour timings) is recorded only when the push service accepts the notice. A
    failed notice stays due and is tried again after 60 s, then at each pass, until it's
    delivered or no longer due.
  - A subscription whose device is no longer active (revoked, retired, discarded, or the person
    gone) ends at the next pass (journaled `dropped`) and is never sent to.
  - The service worker `/sw.js` (scope `/`, allowed by `worker-src 'self'`) shows the notice and
    opens the portal; it holds no session.
  - Lab settings in `portal`: `push_hosts` (more host names, any port), `push_ca` (a CA file
    for them), `push_interval`, `push_contact` (`https:` or `mailto:`).
- `status` gains `"portal": {"origin", "port", "sessions", "push": {"available", "sent", "failed",
  "dropped", "subscriptions"}}`, or `null` with no portal.

Portal vulnerable controls (tests only): `portal_any_host`,
`portal_no_origin_check`, `portal_any_origin`, `portal_no_session`, `portal_other_persons_view`,
`portal_reusable_challenge`, `portal_session_outlives_device`, `portal_shows_handles`,
`portal_no_idle_timeout`, `enroll_unchecked_create`. Broker controls for step 48: `enroll_without_existing_device`, `pending_device_signs`, `enroll_code_reuse`; device helper: `enroll_code_in_query`. Push (step 49): `push_payload_details`, `push_to_revoked_device`, `push_any_endpoint`, `push_follows_redirects`, `push_repeat`, `push_marks_before_delivery` (step 52). Step 50: portal `portal_any_device_signs`, `portal_truncated_display`; broker `portal_stop_widens`.

`purser-admin` (`python3 -m purser.admin`) is the command-line client; `gateway/service/install.sh` installs the service as a systemd user unit in WSL.

## Durability and recovery

## Elapsed time

The clock keeps two counts (D7):

- **`now`** is for deadlines that end authority: grants, approvals, nonces, and when a recovery lapses. Where the sources disagree, it takes the larger estimate, so authority ends early rather than late.
- **`measured`** is for waits that grant authority: a recovery's 72 hours. It counts only time the machine measured itself.

On a real clock:

- **Within one boot**, the kernel's boot-time counter (which counts suspend) measures time, including while the gateway is stopped. If the wall clock moves more than 5 seconds further than the counter between readings, as when a virtual machine is paused, the difference counts toward `now` only. A wall clock moving backwards is ignored.
- **Across a reboot** (a different boot ID), the counter starts over, so only the wall clock knows the gap, and anyone with the machine can set it. The gap counts toward `now` (never negative) and not toward `measured`. The clock is **uncertain** until it is confirmed: by the service itself once the system reports its time synchronized with network time (`timedatectl`'s `NTPSynchronized`; looked at every 2 seconds for 2 minutes after the service starts, then every minute; journaled as `clock_confirmed`), or by the operator with `purser-admin clock confirm` (`clock.confirm`; `clock.certain` in the lab). Meanwhile deadline-bound work reports `clock_uncertain`, and no recovery completes.
- The gateway saves the clock when it opens its database and every 2 seconds after.

## Persistence

All broker state persists in `<root>/broker.db`: handles, revocations, pools, operation IDs, the journal, and the clock. Peers' connections don't persist. After a restart, the harness attaches each peer again under the same name, and that peer's handles still work for it and only for it.

**Schema versions (step 33).** `broker.db` records its schema version in SQLite's `user_version` (0 for databases made before versioning).
- **Upgrading:** on open, each migration above it runs in order, in its own transaction together with the version bump.
- **The copy first:** before the first migration of an existing database, a copy is saved as `broker.db.v<N>-<time>.bak` (owner-only, via SQLite's online backup).
- **Newer state:** a database at a version above this gateway's latest is refused at startup.
- **Only additions:** migrations only add tables and columns, and never rewrite a grant, a status, or a budget.

| Version | Migration |
|---|---|
| 1 | Baseline tables as of step 27, created where missing (a step 24 database gains `mail_evidence`) |
| 2 | `http_credentials.idem_window` and `http_exchanges.sent_at` (D29), where step 28's own open didn't add them |
| 3 | Locker: wrapped data key and encrypted credential versions; exchange credential reference/version for redaction; overwrite retired plaintext HTTP values |
| 4 | Accounts and shared pools; grant account scope; effect-account associations; all transmitted credential versions for reply redaction |
| 5 | Person-signed root requests and durable request replay/proof records (D28) |
| 6 | Owner-signed account requests with sealed pending credentials and account revision counters (D28/D30) |
| 7 | Object owners, owner-signed shares and each signed root's per-object basis (D31) |
| 8 | `root_envelopes`: signed roots bound to their person's recipient/endpoint envelope (D31(4)) |
| 9 | Indexed journal columns `kind`, `decision`, `grant_ref`, `requester_grant`, copied from each existing entry's body (step 43) |
| 10 | `grant_read_pools`: the read pools each grant draws on (D32-C1); none for existing grants |
| 11 | `grant_operations` and `grant_spend_pools`: typed operations and per-currency spend pools on grants (D32-C2) |
| 12 | `mounts` and `mount_files`: mapped directories and the last content hash seen for each file (D32-C3) |
| 13 | `push_subscriptions`: one Web Push subscription per device (D33-C2) |
| 14 | `grant_creates`: the folder a grant may add files to, and the pool that counts them (D32-C5) |

The service's `status` reports `schema`, and its log says when it migrated and where the copy is.

**Locker (D30, step 34).** Service settings accept `locker: "tpm" | "file"`;
the default is `tpm`, and lab services explicitly choose `file`. `status.locker`
is `{backend, available, reason}` (`reason: "locker_locked"` when unavailable).
No key or credential is returned. Effects needing credentials refuse with
`locker_locked`, `credential_revoked`, `credential_missing`, or
`credential_changed` (rotation during setup); no authority is reissued. Checks run
at admission, commit and after connecting. Reconciliation stays uncertain when
its credential is unavailable. Retired versions can redact, never authenticate.

Migration 3's intentional exception to additions-only is the retired plaintext
column: equal-length zeros under SQLite `secure_delete`, followed by checkpoint
and vacuum of the active database. Pre-upgrade backups retain plaintext; Purser
never deletes them. See [Locker operations](locker/README.md) for build, restore
scope, file-key custody and operator handling of old copies.

| Point | What is durable when it's reached |
|---|---|
| `write.admitted` / `send.admitted` | Nothing new |
| `write.intent` | The write decision, naming the object and version it will publish |
| `write.published` | That, plus the version in the store, whose attribution names the decision |
| `send.intent` | The send decision, the operation ID, and a reservation in every pool |
| `send.connected` | That, plus an open connection to the service (HTTP, and mail through a mail server only); nothing of the effect has been sent. The final check comes after this point |
| `send.uploaded` | The same, and the mail server holds all of the message but its closing `.` (mail through a mail server only). The final check is repeated after this point |
| `send.handed` | That, plus whatever the receiver did |

On startup, the broker resolves anything left between intent and outcome:

- A write intent whose version reached the store is recorded as `published`; otherwise as `not_published`.
- A send intent becomes `uncertain` and keeps its reservation. A crash is no evidence that nothing was sent.

Uncertain sends stay uncertain until `reconcile` gets an answer from the receiver. Repeating the operation ID meanwhile returns `uncertain` and sends nothing.

## Receiver channel

Mail: broker to receiver `{"mail": true, "recipients": […], "raw", "idem"}`. The receiver behaves like a relay: `recipients` is the envelope, exactly who gets a copy.

Broker to receiver: `{"recipient", "idem", "body"}`, where `idem` is the broker's send decision ID. It is unique, and it is the key that links the receiver log to the journal. Receiver to broker: `{"idem", "ok"}`. The broker ignores replies whose `idem` doesn't match the one it is waiting for. No reply within the acknowledgment timeout means the outcome is `uncertain`.

Reconciliation: broker to receiver `{"query": idem}`, answered with `{"idem", "arrived"}`. "Arrived" means the receiver accepted it, at any time, including before a receiver restart. This is the fake receiver's contract. A real receiver's answer is only as good as its own idempotency contract (note 40).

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
