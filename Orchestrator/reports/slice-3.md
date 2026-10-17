# Bosun slice 3 validation

**2026-10-16.** Implements worker-owned assignment enforcement and Bosun's outbound authenticated worker channel. All changed/new files are under `Orchestrator/`. Purser is used only through its public wire/control protocols and as a subprocess test target; no gateway implementation is imported and no Purser database is opened.

## Delivered

- Workers durably accept explicit assignments and inspect every handle through their own authenticated `handle.describe`. Roles, operations, object/write scopes, input pins, recipients, endpoints and sender limits are checked before acceptance.
- Every work operation requires a current run/role/generation and the correct assigned handle. Analysts/assembler have read/write only; the sender has read plus mail/approval/status operations. Derive, revoke, invitations, person decisions and other operations are refused. Bootstrap hello grants no authority.
- Higher generations replace lower ones. New equal/lower assignments are refused; replay of the identical current assignment command returns its saved receipt without creating another assignment. Restart retains the generation fence, exact command content and operation outcomes.
- Worker-owned SQLite stores command intents/results and an append-only audit of assignments, attempts, denials and outcomes with operation/decision IDs. It does not replace Purser's records.
- A worker connects outward over pinned TLS 1.3 to Bosun, default port 8744. A 0600 bootstrap bundle pairs an expected peer with a 32-byte single-use expiring channel token. The worker creates a separate channel Ed25519 key; reconnect signs a fresh challenge. Per-connection sequences and reply IDs reject replay/confusion.
- Pipe and network transports share the dispatcher and proxy interface. A reconnect restores the same assignment and stable command IDs; it never invents another worker identity or refunds an uncertain effect.
- A runnable WSL lab/coordinator and Mac worker path, with manual Windows forwarding. The coordinator starts nothing in Purser; the operator starts the separate lab. See [the Mac steps](../README.md#run-the-mac-worker).

## Validation

The unmodified slice 2 suite passed first: **92 tests in 44.53 seconds**. The final mutation sweep first ran an unmodified **142-test passing baseline in 58.58 seconds**; **all 41 planted bugs were caught**, with source restored after each.

After restoration, **three consecutive complete runs passed: 142 tests each, in 58.25, 58.97 and 61.37 seconds, with no skipped tests**. Each includes all six real-gateway scenarios below and the separate-process channel attacks. Logs remain under ignored `.runtime/validation-slice-3/full-1.log`, `full-2.log` and `full-3.log`. These are Bosun suite results, rather than a claim to rerun the independently maintained gateway suite.

### Real processes and independent outcomes

| Run | What is exercised and observed |
|---|---|
| Baseline | Real Purser using official `--advertise none`; no broker globals are edited. Four local worker processes enforce assignments. The conservative replay path remains. |
| All features | Real advertised Purser features; invitation replay/reissue, worker restart, exact compute replay and send status after revocation. Store files contain exactly one new version per output; receiver log has one delivery. |
| Person approval | Person-rooted delegation, exact display hash/signature and status polling. The assigned sender refuses a second logical operation ID. An independent hostile gateway probe confirms D23 still refuses a second separately approved send for budget. The coordinator receives no person signing key. |
| One network worker | `analyst_b` enrolls and connects over 127.0.0.1 from a separate process; the other three use local pipes. The report bytes, writer attribution, output histories and external receiver records are independently checked. |
| Disconnect during compute | The real gateway pauses the remote write at `write.admitted`. The test closes Bosun's channel while the worker is inside publication, resumes Purser, and lets the worker reconnect. The same assignment/write ID yields exactly one new draft version and one report delivery. |
| Runnable demo commands | The operator lab starts Purser as a subprocess; coordinator CLI and remote-worker CLI run in separate processes. Printed state is complete with three verified artifacts. Actual store bytes and one independent receiver record corroborate it. Bundle codes/tokens are absent from CLI output and worker arguments. |

Authentication attacks run against an independent coordinator-channel process over real TLS: reused/guessed/expired tokens, old challenge signatures, another signing key and replayed/out-of-order message sequences. Wrong certificate pinning sends no token and leaves registration unused. Coordinator registry restart retains the enrolled key and consumed token. Bundle mode and channel/Purser key separation have explicit cases.

Both local and network workers refuse foreign handles and over-broad grants. Unit attacks additionally cover forbidden operations, stale assignments/requests, analyst-induced mail, baseline wrong-version reads, lost generation persistence, changed command content and missing audit history. Every named disabled control demonstrates the corresponding attack succeeding.

The network test scans coordinator-owned reachable state (including callable captures) and runtime files for raw/base64 worker Purser and channel keys. Neither is present; the two keys differ. It also excludes the person's private key. The observer opens only the worker's own audit database for assertions; it never opens Purser's database. One successful remote write is present in the worker audit, alongside denied misuse attempts.

### Planted bugs

The runner first requires an unmodified passing full suite, then plants one bug, requires a test failure rather than a collection failure, and restores the source in `finally`. Its original 24 cases remain, with the process-computation case adjusted to the explicit assignment path.

Seventeen additional planted bugs cover foreign handles, role operations, stale generations, grant width, analyst send authority, audit recording, operation bounds, assignment persistence, immutable command content, token reuse, token guessing, token expiry, challenge replay, forged channel signatures, sequence replay, channel-key reuse and world-readable bootstrap files. Logs and machine-readable results remain under ignored `.runtime/mutations/`.

## Remote-channel threat model

| Piece | Stops | Does not establish |
|---|---|---|
| TLS 1.3 and exact coordinator pin | Wrong coordinator, passive disclosure/modification of codes, assignments and results in transit | Safety of a compromised coordinator/certificate key, host isolation, certificate rotation policy |
| Secret 32-byte token, hash, expiry and durable single use | Guessing initial registration, reuse or replacing an enrolled channel key | A stolen bundle's first redeemer being the intended operator; token deadlines assume a functioning host clock |
| Separate worker channel key and fresh signed challenge | Purser-key exposure through channel auth, another key impersonating the worker, cross-connection proof replay | Program attestation, operator identity, safety after worker-key theft |
| Directional sequence numbers and reply IDs | Replayed/out-of-order frames and a stale result settling another request | Availability against dropped connections or resource exhaustion |
| Worker role, grant and assignment checks | Driving an unassigned handle, using broader grants, sending as an analyst, stale-generation operations | Whether the coordinator's chosen assignment reflects the person's intent; it still chooses higher generations within its source authority |
| Durable worker generation/command records | Restart forgetting the fence, changed-content ID reuse, duplicate publication on response loss | Power-loss hardware guarantees beyond SQLite/fsync or tamper-proof evidence on a compromised worker host |
| Independent Purser result/receipt verification and budgets | Accepting invented results/delivery; widened authority or budget reset through the channel | Analytical correctness, secrecy of retained copies, user intent within authorized scope |
| Process/key ownership | Copying worker private keys into coordinator state or bundles | Protection from hostile processes sharing an OS account, malware or an altered trusted base |

The channel carries task control, peer-bound handles and results; it creates no Purser grant itself. A compromised coordinator can still exercise its own ordinary source authority and choose new role-conforming assignments. This slice provides the requested worker boundary, not a new independent human authorization system.

## Mac handoff and limits

The [README](../README.md#run-the-mac-worker) documents Python 3.12+ with OpenSSL/TLS 1.3, package copying, the separate operator lab and coordinator, secret-bundle transfer, worker command, state retention and cleanup. Ports are Purser 8742/Windows 8743 and Bosun 8744/Windows 8745. The included forwarder is a copy of the existing helper and is run manually; no firewall, WSL networking or system certificate settings were changed.

The complete command path is tested locally. Physical Mac hardware, LAN forwarding, Windows Firewall and real NAT are not exercised here. The demo sends only to its local receiver and uses fixture authority; it is not a real email provider or a new Touch ID demo. Use fresh identities for a new lab; reconnect preserves existing state. Lost state requires a new peer/invitation/bundle.

These are research services: no connection-rate limits, attestation, production certificate lifecycle or encrypted private-key storage is added. Audit files are local evidence, not cryptographic attestations. Purser does not journal each read. Baseline advertisement still lacks broker writer attribution and independent receipt corroboration; worker policy improves its version discipline but cannot supply absent gateway evidence.

## Requests to Purser

No new operation or wire-shape change is required for this slice. Existing `handle.describe`, invitations/reissue, command IDs, attribution, approvals and status lookups suffice. Baseline tests now use the official `--advertise none` interface rather than editing `FEATURES`.

## Changed/new files

`README.md`, `protocol.md`, `design.md`, `forward.ps1`, this report; `bosun/assignments.py`, `bosun/channel.py`, `bosun/tls.py`, `bosun/lab.py`, `bosun/remote_demo.py`, `bosun/fake.py`, `bosun/recovery.py`, `bosun/transport.py`, `bosun/worker.py`, `bosun/workflow.py`; `tests/channel_server_actor.py`, `tests/test_bosun_assignments.py`, `tests/test_bosun_channel.py`, `tests/test_bosun_remote_demo.py`, `tests/test_bosun_remote_report.py`, `tests/test_bosun_real_gateway.py`, `tests/test_bosun_wire.py`; `tools/mutation_check.py`.
