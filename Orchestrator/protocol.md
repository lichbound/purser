# Bosun protocol through slice 8

## Standing service and schedule records (slice 8)

No gateway wire operation changes. Operator setup runs `purser.admin` as a subprocess with `status`, `doc add`, `root issue`, `root invite`; the operator easy shell additionally uses `agents` and `pair open`. Coordinators and scheduled runs use only existing signed wire calls. They receive no service directory or operator socket. No systemd unit is touched except by the explicit user-timer installer.

`service_setup --state DIR --person PERSON [--directory DIR --recipient ADDRESS --input-a FILE --input-b FILE --prefix NAME --peer NAME --lifetime SECONDS --reports N --model-endpoint 'POST URL' --model-calls N --grant-recipient ADDRESS --confirm-send]` creates initial version-1 documents, a bounded interim root, an invitation and coordinator enrollment. Default lifetime is 604800 seconds (maximum), reports 7, model calls 1; no model is used unless its endpoint is set. Inputs default to sample bytes. Root budget is reports times (two analysts' model calls plus one mail), or reports without a model. The coordinator invitation leaves 30 seconds below the source lifetime.

Private `coordinator.json` is the existing `{address,pin,peer,key,parent,effect_seconds}` configuration plus fields from `Report`: input/output object IDs and versions, recipients, subject, optional model configuration, extra input arrays and mail-lookup metadata. `key` is base64 of this coordinator's Ed25519 private key; `parent` is its own enrolled handle. Mode 0600, parent directory 0700. Runtime loading rejects fields outside this allowlist. No operator state path, credential, worker key or person's key belongs here.

Operator-only `setup.json` contains `{phase,state,person,root?,object?}`. Exclusive creation fences concurrent/repeated setup. `root` appears only once its reply is received; interruption at `issuing_root` may mean the root exists without a locally known ID. `enrollment.json`, if interrupted during enrollment, holds this coordinator's generated key, invitation and address, and is removed after successful setup. It must never be printed. Neither file is read by the coordinator.

`schedule --config PATH --directory PATH --name NAME` advances one invocation using four confined local workers. Optional `--remote-host HOST --share PATH --person PERSON` selects analyst B over the Mac channel (three local workers). Gateway public port defaults to 8753, channel public port 8745, channel listener 8744; explicit port/timeout options support temporary test listeners. Remote scheduling requires prior person pairing and a published kit. It performs no operator action. `easy --service DIR` supplies the operator preparation and uses the same reservation.

The mode-0600 record `schedule.json`, beside the coordinator configuration, is:

```json
{"next":2,"active":{"run":"weekly-report-000001","directory":"/absolute/run/directory","configuration":"sha256-of-canonical-client-config"}}
```

`next` is a monotonically increasing sequence; `active:null` permits another run. `schedule.lock` is an exclusive nonblocking flock, held through execution and export. Allocation and reservation are fsynced before dispatch. An active reservation overrides a new invocation's name/directory, but a changed configuration hash is refused. It survives coordinator termination. Only a completed report with revoked effect branches, a complete metrics effects view and no held reservations clears it. Terminal uncertainty or incomplete evidence never allocates a second run. The guarantee covers invocations sharing this enrolled configuration directory, not adversarial copies or unrelated clients.

Each finite run has `controller/run.sqlite`, `controller/metrics.json`, local `workers/` (outside controller state), and, in remote mode, retained channel TLS/registry/bundle state with analyst B on its own machine. Gateway restarts must keep the same reachable address as well as its certificate; the tests choose a random port initially and reuse that bound port on restart. Restoring a gateway under a different address requires explicit operator/client configuration work, not silent identity rebinding.

`controller/metrics.json` is an atomic mode-0600 export beside the ledger:

```json
{"schema":1,"run":"weekly-report-000001","observed_at":1792400000.0,"available":true,"metrics":{"runs":[],"completion_rate":{}}}
```

The real `metrics` value is slice 7's complete result for this one run; the example abbreviates it. On an exception it instead has `available:false,error:EXCEPTION_CLASS,reason:TEXT`, with no invented totals. A successful call may still report partial lineage evidence inside its metrics; consumers must check `effects.complete` and unavailable fields. `observed_at` is coordinator wall time. Export failure cannot erase the ledger or clear its reservation. No secrets or raw client config are added to this export. Future panes may consume it without acquiring coordinator keys or the operator socket.

Service-mode Mac metadata uses `{mode:"existing",gateway,fingerprint,person,run,created}` after pairing, or the operator's ready pairing window plus those fields on first use. Reachability and pin checks precede worker launch; an existing Mac device must match gateway, person and certificate. Shared worker bundles are written privately and atomically. One Mac/shared-folder flow is supported at a time. No forwarder or network setting is changed automatically in service mode.

Bosun calls Purser v1. This describes client behavior and changes no gateway contract. Remote requests use pinned TLS 1.3 and Ed25519 signatures over these exact bytes:

```text
purser-remote-v1\n<base64 connection challenge>\n<sequence>\n<peer>\n<exact request JSON>
```

Frames are a four-byte unsigned big-endian length followed by a UTF-8 JSON object, at most 1 MiB. Request fields are `v`, `id`, `op`, `handle`, `args`. The proof envelope is `{"req":text,"proof":{"peer","seq","sig"}}`. Replies correlate `re` to `id`. A pre-request `unknown_session` denial has `re:null` and is recognized only as a session-authentication refusal. Other unusable replies become `ReplyLost`. Transport never retries effects automatically.

## Signed setup and renewal (slice 10, D34)

No gateway wire operation changes; Bosun uses `root.request` and `root.status` (Purser step 36) as an
ordinary client.

`python3 -m bosun.signed --state DIR --person PERSON --recipient ADDRESS --invitation FILE [--directory DIR
--input-a FILE --input-b FILE --prefix NAME --grant-recipient ADDRESS --lifetime SECONDS --reports N
--model-endpoint 'POST URL' --model-calls N --address HOST:PORT --confirm-send --wait SECONDS]`:

1. Refuses unless the service's `status` reports `root_authority.mode: "signed"`; interim services keep
   `service_setup`.
2. Checks that the invitation file's `certificate_sha256` (from `purser_person.py invite-client`, a
   zero-operation invitation, D28-C2) equals the service's.
3. Adds the five documents with `purser-admin doc add ... --owner PERSON` (D31). No operator root is issued.
4. Writes the coordinator's new Ed25519 key to `setup.json` **before** enrolling with the invitation, so a
   lost enrollment reply can't orphan the identity.
5. Sends `root.request {"person", "scope", "idem": "<peer>-setup"}`. The scope is exactly:
   - `ops` derive, read, send and write (plus http with a model);
   - the five `objects`;
   - `recipients`: the recipient and the grant recipient;
   - `expires_in`: the lifetime;
   - `budget`: reports × (two analysts' model calls + 1 mail), or reports without a model;
   - `endpoints`: the model endpoint, if any.

   After a lost reply it asks again under the same `idem`, and the gateway replays the same request.
6. Polls `root.status` every 2 s for up to `--wait` seconds (default 280; requests expire after 300). It
   adopts only a status that is `approved`, names this coordinator as `requester` and this `person`, has a
   `scope` canonically equal to what the gateway first recorded for this request, and has an active
   `grant_status` and a handle. Declined, expired or used requests stop setup; a mismatched approval is
   refused. If the wait ends first, setup exits 2 with nothing adopted. Rerunning resumes from `setup.json`
   and never asks twice.
7. Writes `coordinator.json` exactly as interim setup does (the adopted handle is `parent`), and a mode-0600
   `authority.json` beside it:

   ```json
   {"schema":1,"mode":"signed","person":"matt","scope":{...},"lifetime":604800,"reports":7,
    "request":"root-...","grant":"g-...","renewal":null}
   ```

   `setup.json` additionally holds `{documents, key, address, peer, idem, request, scope}`. It holds the
   coordinator's key and must stay private.

**Renewal.** Before reserving a new run, `schedule` calls `signed.ensure_authority`. It does nothing for an
interim coordinator (no `authority.json`) or while a run is unfinished. Otherwise it describes the
coordinator's root grant. With 24 hours or more left and no renewal in progress, it does nothing. Otherwise:

- It sends `root.request` with **the same scope as `authority.json`** and `idem`
  `<peer>-renew-<grant>-<attempt>`, recorded in `authority.json` before the wire.
- It polls as in setup. On adoption it replaces `parent` in `coordinator.json` and records the new request
  and grant.
- A declined or lapsed request starts attempt *n+1* at the next tick.
- While unapproved, `schedule` returns `{"run": null, "state": "waiting_for_authority", "detail",
  "reserved": false}` (exit 2) and reserves nothing.

An expired root counts as 0 seconds left.


`hello` takes `handle:null`, `args:{}` and must return the expected `peer`, `protocol:1` and optional `features` array. Omission means baseline; malformed features or wrong identity/protocol is refused. Unknown names are ignored. Live constructors accept no manually enabled feature profile.

| Gateway feature | Client flag |
|---|---|
| `object_views` | `object_views` |
| `write_idem` | `write_idem` |
| `requester_pools` | `requester_budget` |
| `send_decision`, `status_by_idem`, `command_idem`, `invite_reissue`, `approval_status`, `read_attribution` | Same name |
| `effect_seconds`, `lineage_view` | Same name |

Both coordinator and workers negotiate. The fake advertises fixture-selected capabilities; that is not a live override.

With `effect_seconds`, `hello` must carry a map including positive finite `http.send` and `mail.send` figures; `dispatch.send` is optional. Missing, boolean, zero, negative or nonfinite advertised bounds are refused. An unadvertised map is ignored. Configured fallback figures are carried as `effect_seconds` in coordinator configuration, bootstrap metadata and remote bundles; they never enable a feature. The timing source is printed in live coordination and inspector output. Effect reply waits add 30 s queueing plus 15 s transport. Pipe and TLS proxies derive complete-assignment waits from the negotiated bound and assigned call count; direct effect requests also cover the effect wait. These margins do not bound arbitrary queueing.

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
| `tree` / `handle.tree` | `{}`; requires advertised `lineage_view`; result `chain` (holder names above, root first), `grants` (caller root with `parent:null`, then descendants parent-first) |
| `effects` / `effects.list` | Optional `after`, `limit` 1–200; requires `lineage_view`; result `effects`, `next` (decision cursor or null) |

Tree entries carry `grant`, `parent`, `holder`, `ops`, `objects`, `writes`, `pins`, `recipients`, `endpoints`, `max_recipients`, `sends_left`, `expires_in`, `status`. Effect entries carry `decision`, `op`, `grant`, `holder`, optional `requester_grant` and `idem`, `target`, `status`, `reservation`. Send reservations are `held`, `spent`, `released`; writes have null. `in_flight` and `uncertain` remain unresolved. Both APIs work through the coordinator's held handles after expiry or revocation, and never return handles. The inspector's input/generation/assigned-ID labels are separate coordinator-ledger classifications.

Every workflow derive, invite, write and approval request uses its stable durable command ID as `idem` when supported. Identical issuance replay returns the original handle or approval. Invitation replay returns the original invitation with `code:null`; reissue invalidates the previous code and cannot replace an enrolled peer. Changed commands never get fresh IDs to escape a conflict.

Before first dispatch, the sender waits for `approved`. Pending, declined, voided, expired and used decisions do not authorize a new effect. After dispatch, outcome recovery proceeds independently of the approval's now-used state. Person enrollment, `approval.show`, exact display signing and `approval.decide` belong to the separate person's device, represented only by the integration test helper.

## Worker transport

The launcher invites each worker with no operations or objects. Address, trusted pin, expected peer and code go in `BOSUN_BOOTSTRAP` to `python -m bosun.worker --fd FD --state DIRECTORY`. No code, pin or private key goes on the command line, neither the worker's nor bubblewrap's. Invitation pins must match the coordinator's authenticated pin. The worker receives only a fixed environment (`PATH=/usr/bin:/usr/local/bin`, `LANG=C.UTF-8`, `PYTHONDONTWRITEBYTECODE=1`) plus Bosun's own variables; nothing is inherited from the coordinator.

**Confinement (slice 6).** On Linux, `launch_workers` confines every local worker by default with bubblewrap (`bosun/confine.py`): `--unshare-all --die-with-parent --new-session --cap-drop ALL`, a seccomp filter, read-only `/usr`, the Python runtime and `bosun/` at `/opt/bosun/bosun`, the worker's own state directory read-write at `/state`, a private `/tmp`, minimal `/dev` and `/proc`, and a read-only root. A trusted `enter` step inside the sandbox checks that only fds 0–2, the coordinator pipe and the dialer channel are open, that 0–2 are `/dev/null`, and sets hard limits before exec: 64 processes, 128 open files, 2 GiB address space, 120 s CPU, no core files. Missing bubblewrap is an error naming the install command. `--unconfined` (on `bosun.easy` and `remote_demo coordinator`) is an explicit, warned opt-out; there is no silent fallback. Remote (Mac) workers are not confined.

**Local dialer.** A confined worker has only loopback in its own network namespace. To reach Purser it asks a trusted dialer thread in the launcher over a private `SOCK_SEQPACKET` pair (`BOSUN_DIALER_FD`). The request is exactly `CONNECT`, with no address and no ancillary data. The dialer opens TCP to the one gateway address resolved at launch and replies `OK` with the connected socket as one `SCM_RIGHTS` descriptor, or `NO`. Anything else is refused, and each worker gets at most 128 connections. The worker then runs its usual pinned TLS 1.3 and signed session over that socket, so the dialer never sees plaintext, keys or handles. A passed socket still belongs to the host's network namespace, so the seccomp filter refuses `connect` (and `io_uring`) inside the sandbox: a worker can't disconnect it with `AF_UNSPEC` and reconnect it elsewhere.

Before enrolling, the worker saves its own generated key, expected peer, address, pin and pending code in its `identity.json`: mode 0600, atomic replacement, file and directory synchronization. A POSIX lock prevents two owners. The coordinator never opens that file; worker state stays outside its runtime tree. Successful enrollment clears the code. On restart, hello signed with the persisted key also proves enrollment whose reply was lost. Failed or uncertain authentication does not justify generating a new key.

Both transports use a shared request dispatcher. Local startup returns `{"ready":peer}`. Requests contain `id`, durable `command`, `context:{run,role,generation}`, `op`, `handle` and `args`; replies echo `re:id` and contain `result`, typed `error`, `lost:true` or `paused:string` with optional `retryable:boolean`. A broken or uncorrelated connection closes before another command can consume a stale reply. `hello` and read-only `handle.describe` are available before assignment; the gateway still checks the worker's ownership. Other work goes through the durable assignment policy. The retry hint never proves an effect settled.

`assign` has `handle:null` and arguments `{run,role,generation,handles,inputs,output,base,idem,recipients,recipient,subject}`. The last three fields specify the permitted grant recipient set, intended delivery recipient (possibly requiring approval) and report subject. Handles are `{read,write}` for a compute role or `{read,send}` for the sender. Inputs are exact `[object,version]` pairs. Assignments are recorded in the worker's own synchronized SQLite database before acknowledgment.

One worker state directory is bound to its first run/role. Only a higher generation can replace its assignment. A fresh equal/lower assignment is refused. Replaying the **same command ID and identical current assignment** returns its existing receipt, allowing acknowledgment-loss recovery; this does not accept a new equal-generation assignment. An old assignment receipt cannot rewind a later generation.

Before accepting, the worker describes each handle through its own Purser session. Required operations must be present and no extras are allowed. Objects, writable objects, pins, endpoints, recipients and sender limits must fit the assignment. Supported read pins must exactly match assigned input versions. Baseline grants may lack pins, but worker-side reads still require the exact assigned object/version. No coordinator-supplied metadata substitutes for the gateway description.

| Role | Permitted operations |
|---|---|
| Analysts, assembler | `obj.read` on the assigned read handle; `obj.write` on the assigned write handle |
| Sender | `obj.read` on the read handle; `mail.send`, `approval.request`, `approval.status`, `status.get` on the send handle |

All other operations are refused, including derive, revoke, invite and person decisions. Write object/base/ID and send recipient/input attachment/ID constraints are checked locally. Every operation must carry the current context and assigned handle. Worker command IDs bind exact content; the worker commits a sending record before a broker call and records its result plus decision/operation ID afterward. The append-only audit records assignments, attempts, outcomes and denials. Reads are audited locally; Purser intentionally does not journal each read, so those cannot all be corroborated against a gateway journal.

`compute` is a Bosun operation, not a gateway operation. Arguments are `role`, exact input pairs, `output`, expected output `base`, `read_handle`, optional write `idem`; they must match the current assignment. The envelope handle is the assigned write handle. The worker computes, reads and writes inside its process and returns exactly `{object,version,digest}`. The coordinator verifies that version, bytes, digest and advertised writer peer through its own Purser read.

## Outbound network channel

The worker connects to Bosun on TLS 1.3, default port 8744, pinning the coordinator's DER SHA-256 certificate with the same strict client used for Purser. Windows demo forwarding is 8745 → 8744; Purser remains 8743 → 8742. Pins and private keys are separate for the two services.

The coordinator writes a mode-0600 JSON bundle with `gateway_address`, `gateway_pin`, `invitation_code`, `channel_address`, `channel_pin`, `channel_token`, `peer`, and `effect_seconds` (configured fallback map or null; older bundles omit it). The token contains 32 random bytes encoded as base64; only its hash is stored in the coordinator's channel registry. Pending tokens expire after 600 seconds by default. Reissue of an unconsumed channel token preserves its existing expiry. A registered peer cannot be replaced. Bundle copying is an operator action through a trusted route, never an argument containing the secret itself or a log dump.

On each TLS connection, the server sends `{challenge:base64_32_random_bytes}`. The worker signs these exact ASCII bytes with its **separate channel Ed25519 key**:

```text
bosun-channel-v1\n<base64 challenge>\n<peer>\n
```

First registration sends `{peer,challenge,signature,public,token}`. The server verifies token hash, unused state, expiry, challenge equality and key possession, then atomically records the public key and burns the token. Later connections send only `{peer,challenge,signature}` and must match the stored key. A token-bearing replay is refused even if it presents the registered key. The server acknowledges `{authenticated:peer}`; authentication failures are generic.

The worker persists its channel key before registration and probes ordinary key authentication first on reconnect. That recovers a first-registration acknowledgment lost after the server committed. It clears its persisted token after success. Losing worker state cannot enroll a replacement key under a consumed token or invitation; a new peer is required.

After authentication, every frame in either direction is `{seq:positive_integer,message:object}`. Each direction starts at 1 and must advance by exactly one; connection sequences reset only after another fresh signed challenge. The message is the same request/reply used by the pipe. IDs correlate replies. The proxy restores the current assignment using its original stable assignment command before resuming operations on a new connection. Worker-side generation, role and grant checks remain the same on either transport.

On a lost compute reply, the exact assignment and nested write ID can replay. The worker's own durable receipt and Purser's idempotency prevent another output version. Socket errors and 20-second idle reads cause reconnect with the existing channel key. No disconnect refunds authority or starts a new identity. The token expiry assumes a functioning coordinator host clock; the channel does not replace Purser's elapsed-time authority rules.

## Outbox and recovery

IDs derive from run, role, generation and action. SQLite records actor, method, exact handle and arguments before dispatch. States are `pending`, `sending`, `done`, `error`, `uncertain`, `needs_reconciliation`, `superseded`. The ledger contains handles, invitation codes and request bodies and must be protected as secret coordinator state. It contains no worker private keys. Step pool issuance uses `<run>:<role>:0:model-allowance`; generation model calls use `<run>:<role>:<generation>:write:model:<k>`. Attempts can change these call IDs only after revoking old grants and independently confirming settlement of every earlier slot. Existing uncertainty always keeps its original ID and allowance.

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

Status verification uses the coordinator's own authenticated connection and ancestor handle, binding peer, `idem`, recipient lists, subject, body SHA-256 and attachment versions. With advertised receipt lookup, the same check corroborates first-delivery claims from the worker. Baseline compatibility trusts the deterministic worker's gateway reply without this independent check. A missing outcome remains uncertain. An accepted receipt is terminal, even if step state did not advance. Lookup remains available after revocation. `Workflow.reconcile(run, decision=None)` uses an explicit decision, stored decision or advertised operation-ID lookup.

## Mail evidence (slice 7)

`status.get.entries` can include `{kind:"mail_answer", decision, receipt}` alongside outcomes. Bosun displays the receipt only from that coordinator-authenticated response, with source `Purser journal through coordinator status.get`. An accepted outcome carrying `{reconciled:true, evidence:"mailbox_copy"}` is accepted and labeled `settled by the provider's copy`; it is not presented as an SMTP reply. The existing exact-effect check in `Commands.reconcile_mail` is unchanged. The inspector also queries `status.get` for listed mail decisions, because `effects.list` does not carry receipts or evidence fields.

Uncertain mail displays `reservation:"held"`, `waiting` and the recovery rule: Bosun never resends; only the gateway's own evidence settles it. Optional `Report.mail_lookup` is boolean/null operator display metadata, not a wire feature: true displays `waiting for the provider's copy`, false `no lookup available`, omission explicitly labels availability unavailable from Purser. Purser currently advertises neither evidence configuration nor journal timestamps.

Control-channel `reconcile` is exclusively an operator operation. `DemoLab.reconcile_mail(ledger_path, run)` inspects read-only, invokes it once if unresolved mail is present, then inspects again. This is a global reconciliation of that lab's uncertain effects, not a coordinator method or new mail-only operation. `easy` uses it after the coordinator has stopped and closed its clients. It leaves the coordinator's historical scheduling result intact. Mail configuration is passed unchanged; no Mac behavior or wire assignment changes.

## Metrics (slice 7)

`python3 -m bosun.metrics --ledger PATH --config PATH [--run RUN]` emits `{runs:[...], completion_rate:{value,completed,total,source}}`. The callable interfaces are `run_metrics(ledger, coordinator, run)` and `metrics(ledger, coordinator, run=None)`. Allowed wire reads are `hello`, `handle.tree`, `handle.describe`, `effects.list`, `status.get` and `approval.status`, depending on advertised features. They never call control operations or write scheduling state.

Each run contains `outcome`, `interventions`, `approvals`, `effects`, `scope`, `after_stop` and `limits`. Raw scheduling state accompanies the complete/stopped/paused outcome; a completed run remains a completion after stop cleanup. Counts and scope facts retain source labels. `effects.complete:false` means partial evidence and unavailable totals. Scope compares pre-assignment/current tree entries with effect counts; `sends_left` is a shared remaining budget and is never summed. Total reads and unsupported figures are null with an unavailable reason; any ledger read count is labeled a subset.

The additive ledger `events(seq,run,at,kind,subject,state,detail)` records host wall-clock observations. Run/step/outbox changes use transactional triggers; replacement, recovery, scope and first-stop facts are explicit events. Existing ledgers remain readable and receive no invented history. Per-step/run wall durations include waits and downtime. Approval latency is request-to-first-recorded-decision-observation. An effect's uncertainty interval is first recorded uncertain observation to first recorded terminal observation, or its ongoing held age. Exact gateway durations are unavailable because its journal has no timestamps. A later settlement absent from the coordinator history has no invented observation time. Stop reports historical `already_accepted` and `still_held_at_stop` beside `currently_held`.

Terminal times require an outbox `status` record owned by the coordinator; mail replies and worker-owned status records cannot establish them, even when they include forged source labels or journal entries. Approval readiness uses coordinator-owned `approval.status` on the run's ancestor handle, recorded as `<run>:sender:<generation>:approval-observation`; legacy `approval-status` commands retain their original identity and are not trusted timing evidence.

## Persistent state formats (slice 9)

These versions describe Bosun's local state, independently of Purser's wire
`hello.protocol` and advertised features. Bosun already requires wire protocol
1 and negotiates features; no gateway schema version is inferred from those.

| State | Contents | Opener / writer |
|---|---|---|
| `controller/run.sqlite` (demo: `bosun.sqlite`) | `meta`, runs, steps, generations/attempts, durable outbox requests and receipts, artifacts, pauses, attribution evidence, event history and triggers | `Ledger`; coordinator/workflow writes; inspector, metrics and demo status use `Ledger(read_only=True)` |
| Each worker's `work.sqlite` | Current assignment, command fingerprints/IDs/receipts, independent audit | `WorkerState` in the local or remote worker |
| `channel/channel.sqlite` | Remote peer names, hashed bootstrap tokens, expiry, consumed flag and registered public keys | `ChannelServer` |
| `coordinator.json` | Enrolled coordinator address/pin/peer/key, parent handle, optional timing fallback and report scope | Operator setup/lab writes; service runner, schedule, remote demo, inspector and metrics read |
| `schedule.json` | Monotone next-run counter and active `{run,directory,configuration}` output reservation | `schedule.tick`, under the existing schedule lock |
| `controller/metrics.json` | Versioned observation/availability envelope and slice-7 metrics | Service runner exports atomically; schedule consumes; intended for a future pane |
| Worker `identity.json` | Gateway address/pin/peer, own session key, enrollment pending/code, optional timing fallback | `worker.identity`; persisted before enrollment and reused on reconnect |
| Worker `channel-key.json`, `channel-registration.json` | Separate channel key; destination/pin and unconsumed token or null | `channel_identity` and remote worker startup/reconnect |
| Bootstrap `bundle.json`, `pairing.json` | Bounded worker bootstrap or operator-published pairing details | Channel/operator shell writes; worker or Mac helper reads |
| `setup.json`, temporary `enrollment.json` | Fail-closed provisioning phase/known root and pending coordinator enrollment material | Operator setup only; existing setup marker always prevents reissuance |
| Demo `fake-service.json` | Explicit simulator authority, objects, budgets, effects, deliveries and feature set | Demo CLI via `demo.export/restore`; never a production authority backend |

SQLite **version 0** means state from before slice 9. **Version 1** is each
store's additive slice-8 baseline. Every migration and its `user_version` bump
commit together. Migration lists are append-only: never edit/reorder a released
step or drop/rewrite stored state. Existing ledger `meta.schema` remains `1`;
it is not the migration counter. Existing unrecognized legacy meta versions
are refused as well.

Before the first pending migration of an existing database, a complete SQLite
backup is saved beside it as `NAME.vVERSION.bak`, or
`NAME.vVERSION-N.bak` if that name exists. It includes committed WAL state,
is created exclusively with mode 0600, and is synchronized before the action.
One copy covers a migration chain. Current-version and new databases produce
none. A failed action/version bump rolls back its entire step, leaving the
pre-migration copy available. Successfully committed earlier steps are not
rolled back if a later step fails. A copy failure prevents all migration work.

Newer SQLite state is refused before changing journal settings. Read-only
openers never migrate or take the controller's writer lock. Version-0 ledgers
with the core tables can be inspected with missing additive history marked
unavailable; otherwise they report `migration needed` and ask for a writer
open. Future versions are refused by the inspector and metrics CLI too.
Database and saved JSON bytes are unchanged by reading. SQLite's normal
read-only WAL access may create/use transient `-wal`/`-shm` coordination files.

All Bosun JSON documents now declare an integer **`schema:1`**. Missing schema
or explicit 0 is the legacy form for configuration, schedule, identities,
bootstrap/provisioning documents and simulator snapshots: its fields retain
their existing meaning and the reader explicitly adds schema 1 in memory.
Read-only reads do not save the conversion. A normal atomic writer save
persists schema 1. No conversion changes keys, assignment IDs, run IDs, effect
IDs, counters, destinations or reserved outputs. Coordinator `schema` is
excluded from schedule configuration fingerprints so the metadata alone cannot
invalidate a legacy reservation. Unknown newer schemas and malformed version
values (including booleans) are refused before using them.

**Metrics schema 1** already existed in slice 8 and promises:

- Envelope `{schema:1, run, observed_at, available}`; `observed_at` is host wall
  time of the export, not a gateway event timestamp.
- With `available:true`, `metrics` contains `{runs:[...], completion_rate:...}`
  under the slice-7 contract above. Each run preserves provenance, unavailable
  reasons, outcome and complete/partial effect evidence. `available` alone
  does not mean the run completed or that enumeration was complete.
- With `available:false`, `error` is an exception class and `reason` explains
  unavailable gateway evidence; no successful metric observation is implied.
- A reader must refuse unknown newer schema; unsupported or absent schema is
  never completion/release evidence. A writer refuses to overwrite a future
  export. Schema 0/unversioned metrics have no supported contract and must be
  regenerated, rather than guessed from their fields.
- A schedule releases only on its existing complete outcome, available and
  complete evidence, with no held reservation. A metrics cache never supplies
  authority or authorizes replay, refund, renewal or another effect.

No Bosun migration opens Purser state. Purser-owned person-device state and
mail/model configuration passed into the lab keep their own formats; Bosun
does not own or migrate them. TLS PEM files, lock files, uploaded input copies,
operator unit files and the Mac code kit are not databases.

## Bounds

One run per ledger, one mutable controller, four roles, three compute generations (one automatic replacement per compute step), 512 commands, 64 KiB per UTF-8 input/output and at most 3,600 seconds per grant within ancestors. The run duration comes from the workload. Derivation leaves five seconds below reported remaining time; assignments pause when any handle cannot cover their estimate. Workers receive separate narrow read/write handles; supported views pin input versions. Run and sender share one-send limits. Model generations share a separate per-step allowance. Stop revokes before claiming success and returns the read-only inspection. Prior data and outcomes remain intact.

With `lineage_view`, the inspector and replacement checks enumerate all decisions under the run and step model allowance handles, including unassigned IDs. Pagination continues to null, with cursor/order checks and a 100-page bound per branch; failure or truncation is incomplete evidence and blocks replacement. Worker limits come from `handle.tree` on the coordinator's source, with no worker impersonation. Without the feature, `status.get` covers known assigned slots only, and stale worker descriptions stay labeled. Accepted transport delivery is separate from model service success. Replacement queries follow confirmed revocation. No inspector query initiates a reconciliation resend.
