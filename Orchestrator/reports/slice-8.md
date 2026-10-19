# Bosun slice 8 validation

**2026-10-19.** Bosun on the standing Purser service. All changes stay under `Orchestrator/`; no gateway or pane implementation changes. No live service, socket, systemd unit, real identity or mail/model credential was queried, read or changed. Every service test starts its own temporary loopback instance with synthetic mail and stops only that process with SIGTERM.

## Delivered

- Operator enrollment in `bosun.service_setup`, using `purser-admin` strictly as a subprocess. It uploads five namespaced documents with `doc add`, issues one interim person-owned finite root, invites the coordinator and enrolls it with its own persisted key. Client config is 0600 in a 0700 directory and contains no operator path or credential.
- Explicit input files or harmless sample notes; a configured model endpoint refers only to a credential Purser already holds. The root lifetime is capped at seven days, budgets are finite, and setup sends no mail. In-grant unattended mail requires explicit confirmation; otherwise the inbox is outside the coordinator's grant and needs a person's exact approval.
- Service execution with four confined local workers, or three local workers and analyst B through the existing remote channel. Local workers retain bubblewrap and their fixed-address dialer. Keys, ledger, worker replay state, run IDs, effect IDs, gateway pin and channel pin survive restarts.
- Named scheduling with one durable reservation shared by all schedule names/runtime-directory arguments using that coordinator config. Unfinished/held work resumes; it is never replaced by a new run over the outputs. Successful completion fences old effect-capable branches before a fresh complete evidence sample can release the reservation.
- Atomic versioned metrics exports beside every run ledger, with availability/partial-evidence semantics. The pane is unchanged.
- An explicit systemd **user** timer installer, including a preview option. It installs only Bosun's unit/timer when Matt runs it, and never changes the gateway unit or system settings. The optional scheduled Mac mode requires prior pairing/kit publication and performs no operator action.
- `easy --service DIR`, separate from unchanged default lab mode. It checks the public gateway address/pin, prints both exact Windows forwarder commands, performs operator setup/pairing if needed, publishes the kit and runs the client coordinator. It never starts/stops/restarts the standing gateway or launches service-mode forwarders. The Mac reuses its own matching device, and refuses a different gateway/person/certificate or an unreachable service before launching a worker.

## Validation

- Full suite: **274 passed in 498.21s (0:08:18)**.
- Subprocess-heavy subset: **195 passed three consecutive times**, in **497.50, 420.96, 427.12 s** (pytest-reported).
- Planted bugs: **11 of 11 caught**, after the clean baseline **21 passed in 95.71s (0:01:35)**.
- All four final suites ran against the same verified source snapshot: `/tmp/bosun-slice8-validation-0pd6u59h`. The manifest records every Python/shell/project source hash and confirms Bosun stayed unchanged through the runs. No xdist is installed; runs were serial.

Gateway work proceeded concurrently. The snapshot was byte-checked against the workspace before testing, then held unchanged for the full run and all three repeats. The manifest records 2 gateway source changes after capture; none affected the tests in progress and no gateway source was edited by this slice. Logs and manifests are in `.runtime/validation-slice-8/` and `.runtime/mutations-slice-8/`.

Final staged whitespace checking removed one surplus blank line at the end of the new test file after validation; no executable statement changed.

### The attacks, observed from outside

The temporary service runs on `127.0.0.1` with port 0 initially; its assigned port is reused on restart so clients retain their address as well as their pin. Tests drive operator operations only through the CLI subprocess. Accepted mail and writes are independently checked through `purser-admin effects`/`grants`, the service's version files and the synthetic SMTP provider's append-only submission log. Coordinator summaries alone never establish an effect.

| Attack | Independent observation | Vulnerable control |
|---|---|---|
| Hand operator access to the coordinator | A probe using only the handed-off configuration issues a new root; the operator grants view shows the intruder's authority | `service_setup.coordinator_operator_socket` leaks its path; normal setup does not |
| Start another named report while its predecessor has published but is unfinished | The broken scheduler writes draft A version 3 while the first run remains unfinished; the real build resumes version 2 and creates only three publications in total | `schedule.overlapping_runs` |

Runtime configuration also refuses non-client fields, independently of setup's protection. These controls preserve Purser's enforcement; the counterexamples exercise Bosun's boundaries without weakening the gateway.

The service-restart test SIGTERMs the service after the first compute publication reply but before Bosun commits that reply. The same state/certificate/address restarts, and replay produces three publications and one mail, without another draft-A version. A separate real coordinator process is SIGTERMed at the same point, with its workers closed; a differently named subsequent schedule invocation resumes the same run and unchanged worker identities. The remote test uses the scheduled CLI, one separately launched remote worker, and three confined local workers; SMTP and operator views confirm completion and metrics export while the service remains up.

Additional cases cover explicit input upload, completed reports followed by new runs, held mail keeping its original reservation/ID, serialization across invocations, configuration drift, interrupted setup refusing reissuance, lifetime caps, explicit mail authorization, unavailable gateway/metrics retaining outputs, later evidence recovery, user-unit contents, Mac identity reuse/certificate mismatch and forwarder preflight refusal. Worker confinement is observed through the actual worker descendant's mount/network namespace and visible root, separately from bubblewrap's outer monitor.

### Planted bugs

`tools/mutation_slice8.py` requires the unmodified slice-8 file to pass before planting anything. Each risky-line mutation runs its targeted test with `-x`, rejects collection errors as evidence, and restores the original in `finally`. Cases cover operator-path leakage, overlapping runs, dispatch before reservation, configuration drift, missing revocation, omitted metrics, overlong roots, unattended mail without confirmation, premature output release, a changed Mac certificate and a skipped LAN preflight.

An earlier clean-baseline attempt found the completed-but-unexported metrics recovery bug: the newly connected client had not negotiated features before sampling a stopped run. No mutations were planted from that failed baseline. Negotiation now precedes the completion shortcut, and the regression proves the same completed run releases its reservation only after a fresh complete sample.

The positive easy-mode handoff test also caught first-device pairing returning `status:"open"`, whereas a ready recovery returns `"ready"`. The operator shell now accepts either only with a pairing code and the matching certificate; waiting/uncertain recovery still starts no worker. The failed baseline again prevented any mutation run.

## Limits

- Interim roots still come from the operator. A scheduler never renews them. The default seven-day grant cannot support indefinite weekly runs. New interim enrollment needs explicit operator action and fresh names; person-signed grant/renewal requests remain Purser phase 4.
- Operator issuance lacks request-ID recovery. If setup loses a root-issue reply, `setup.json` records the attempted phase but may not know the root ID. It refuses to retry automatically. Inspect/revoke through operator tooling before another enrollment; no guessed handle or reset identity.
- The coordinator remains unconfined under the operator's Unix user. Keeping operator sockets/paths/helpers out of its configuration and execution is a component boundary, not OS isolation against malicious coordinator code guessing a same-user socket path. Confined local workers cannot access it. This slice does not claim otherwise.
- Reservations cover supported invocations sharing one coordinator configuration directory. Adversarial copies, manual bypasses or unrelated clients are not a global output lock. A stopped incomplete run requires inspection; no automatic abandonment releases its outputs.
- Scheduling is one invocation per timer event, with exit 2 on a pause. After an approval, another invocation resumes; no resident daemon polls or self-approves. The current Mac helper handles one run per launch, and requires a new launch for later scheduled runs. One shared-folder/Mac flow is supported at a time.
- Physical Mac/LAN/Touch ID, installation on Matt's systemd and real mail/model service use were not attempted. The remote integration runs on loopback as an independent process. PC reachability cannot prove Mac reachability; the Mac does its own check. Windows forwarders and firewall decisions remain Matt's.
- Metrics retain slice 7's provenance and unavailable accounting limits. Gateway changes made concurrently may add timestamps/health APIs; this slice does not infer unsupported fields or depend on them. Existing D25 lineage reads already provide its own branch's authority and effects.

## Mac handoff

Run service setup/easy and the printed forwarders yourself, start the Mac kit, approve the exact report, and inspect the running service's Effects view and the run's `controller/metrics.json`. For scheduled Mac work, pair/publish first, install the optional remote timer explicitly, and start the Mac helper for its next invocation. Keep service, coordinator configuration, run/channel state and each worker's own state across restarts. Default lab commands are unchanged.

## Requests to Purser

1. Person-signed root grant and renewal requests (D28 phase 4), allowing the same enrolled coordinator to request fresh bounded authority without operator-issued replacements.
2. Recoverable operator provisioning/enrollment: a stable caller ID for root issue/invite and a way for an authenticated enrolled session to recover its own initial handle after a lost enrollment reply, without leaking any other holder's handles.
3. A Unix-socket listener for local agents, preserving signed identity and the current fixed-endpoint confinement boundary.
4. A lineage-scoped run summary/export contract for a future pane. `handle.tree`/`effects.list` already supply branch evidence; Bosun's job/step metadata and metrics are exported locally rather than exposed through the operator socket.
5. Continue the slice-7 requests for scoped mail-evidence lookup/configuration, read accounting and durable gateway time semantics. No global reconcile operation is added to the coordinator.

## Changed and new files

All paths below are relative to `Orchestrator/`:

- Updated: `README.md`, `design.md`, `protocol.md`, `bosun/easy.py`, `bosun/remote_demo.py`, `mac/mac_easy.py`.
- Added: `bosun/service_setup.py`, `bosun/service_run.py`, `bosun/service_easy.py`, `bosun/schedule.py`, `bosun/install_timer.py`, `service/install.sh`, `tests/service_fixture.py`, `tests/service_actor.py`, `tests/test_bosun_slice8.py`, `tools/mutation_slice8.py`, `tools/validate_slice8.py`, `reports/slice-8.md`.

## Review (Claude, 2026-10-19)

Approved. The suite passed in an isolated copy against Purser step 32: 274 tests, against a gateway newer than the one this slice was built on, including step 31's background settling and step 32's pane changes.

**The brief's ground rules hold:**
- all changes are under `Orchestrator/`;
- no gateway or harness import;
- only `service_setup` runs `purser-admin`, as a subprocess;
- the coordinator's configuration is checked to hold client fields only;
- the root is capped at 7 days, and the invitation asks 30 seconds less than its root;
- the timer installer is user-level;
- nothing reads `~/.purser` credential files;
- tests start their own service.

**Nine independent planted bugs; six caught:**
- the runtime config check off;
- no schedule lock;
- configuration drift ignored;
- an invitation as wide as its root;
- schedule names unchecked;
- the metrics export swallowed.

**Three survivors are now covered** by four unit tests driving `tick` with an injected runner, and all three are caught:
- releasing the outputs while an effect is still held;
- releasing on partial or unavailable evidence;
- a schedule lock that follows a symlink.

Bosun's suite is now 278.
