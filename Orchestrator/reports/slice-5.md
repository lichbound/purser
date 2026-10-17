# Bosun slice 5 validation

**2026-10-17.** Uses Purser step 23's advertised effect bounds and step 24's D25 lineage view. All changes stay under `Orchestrator/`. Gateway revision `ea19e4f` is a subprocess target; Bosun imports no gateway implementation and opens no Purser database.

## Delivered

- **Timing from authenticated hello.** `effect_seconds` is feature-gated and validated as positive finite numeric bounds. Malformed advertised metadata is refused; an unadvertised field is ignored. The coordinator and each worker negotiate through their own Purser sessions.
- **Waits with explicit margins.** An effect wait adds 30 seconds for broker queueing and 15 for transport. A coordinator compute wait covers every allowed model call, the largest retry pause per call and a 30-second I/O allowance, then adds 30 seconds. Direct effect requests also cover the effect reply wait. Both pipe and TLS proxies set their actual socket waits from this profile and the assigned call count. `check_waits` fails loudly if the queue margin or complete-assignment coverage is lost. In model labs, HTTP's two 90-second phases give a 180-second bound, a 225-second effect wait and a 1,080-second four-call coordinator wait.
- **Configured fallback.** The lab records its configured phase-derived figures in coordinator configuration. They travel to local and remote workers as non-secret metadata, and survive worker identity persistence. Missing advertisement uses these figures and labels the source. Old configurations lacking both use labeled legacy defaults: 180 seconds HTTP, 60 seconds mail. No value in a bootstrap bundle enables a feature. Explicit configuration is needed for a nonstandard legacy gateway.
- **Keep the 3,600-second cap and refuse oversized work.** This preserves the finite authority ceiling. With a local receiver and the advertised 180-second HTTP figure, eight calls need 4,576 seconds and are refused with both computed numbers; six need 3,556 and fit. SMTP's 60-second bound makes six calls need 3,615, so that configuration is also refused; five fit. A faster advertised gateway can fit eight calls. The lab refuses impossible configuration before startup; a resumed run rechecks the cap without renewing its grants.
- **Current lineage evidence.** `handle.tree` through the coordinator's own source supplies current worker-bound grant limits, statuses and parent IDs, with holder names above that source. The inspector drops stale worker descriptions when the feature is present, even if live inspection fails; an error is shown instead. Older profiles retain explicitly stale samples. Grant IDs do not establish a generation: step, generation and ID-assignment associations retain coordinator-ledger provenance.
- **Enumerate effects and reservations.** `effects.list` covers the run branch and separate step model-allowance branches, including prior generations and unassigned IDs. The same enumerator protects replacement after fencing the old grants. Unresolved or incomplete evidence blocks a new generation; inspection never resends. Pages continue to null with cursor checks and a 100-page bound per branch; incomplete enumeration is explicit. Both views remain usable after revocation.

## Validation

- Full suite: **205 passed in 283.60 s**.
- Process/channel subset, three consecutive runs: **126 passed** each, in **260.24, 257.74 and 265.11 s**. The subset repeats whole files covering subprocesses, wire transport, channels, reconnects, remote reports, model calls and slices 2, 4 and 5.
- Planted-bug baseline: **24 passed in 21.21 s**; **all ten bugs caught**, with sources restored.

Runs used a frozen source snapshot against gateway revision `ea19e4f`. All 38 delivered Bosun Python files match the tested executable source; `client.py` differs only in a corrected timing comment. Logs are in `.runtime/validation-slice-5/`, with the snapshot and hashes in `.runtime/slice5-source/` and mutation logs in `.runtime/mutations-slice-5/`. Changed files pass LF and `git diff --check` checks.

`pytest-xdist` is not installed, so runs were serial. During implementation only affected files were run. No real mail or operator credential configuration was read; model configuration and keys in tests are synthetic.

### Real processes and independent outcomes

- An altered worker uses its own fixture key to send an HTTP effect with an ID Bosun never issued. The stand-in provider records exactly one request, the response is lost, and Purser lists the decision as uncertain with its reservation held. The inspector labels it unassigned; replacement cannot advance generation. Stop retains the reservation and sends no retry.
- An unassigned write under the run appears as published, corroborated by the store's extra version. It is not promoted into Bosun's independently verified artifacts.
- Complete reports are inspected with one effect per page to force pagination. All model and mail acceptances and three publications appear; no handle token appears. Remaining model allowance comes from the live tree, not the earlier worker sample. Revoking the coordinator source leaves both read-only views usable.
- An invalid pagination cursor fails closed and blocks replacement. Feature omission preserves the known-ID and labeled stale-description path.
- Socket tests exercise both framed pipes and the TLS-channel proxy path, including complete compute waits and direct HTTP requests. Wire-client tests observe the actual effect timeout selected after hello.
- The kit is published twice into a temporary folder; the second publication replaces an old timing module. Its installer still adds only `cryptography`. No physical Mac or live-provider run was attempted.

### Planted bugs

`tools/mutation_slice5.py` first requires an unmodified passing affected-file baseline, then plants each risky edit independently, runs only its relevant test with `-x`, and restores the file and bytecode cache in `finally`. It uses `-n auto` if xdist is available. This slice's ten cases cover ignored advertised metadata, counting one HTTP phase, a fixed wire timeout, a lost queue-margin check, ignoring assignment call count, ignoring a direct effect wait, bypassing the run cap, inspecting known IDs only, reading one effect page only, and omitting live worker limits. Historical mutation cases remain in the earlier runner; they were not all rerun for this slice.

## Remote-channel threat model

TLS pins, signatures, correlation, separate worker keys, role checks and durable assignments remain unchanged. Timing metadata establishes a gateway bound, not another grant. The worker's local timing and the coordinator's authoritative profile are separate from worker progress claims. An altered worker can still refuse work; it cannot turn a shorter reply wait into more authority.

Purser supplies grant holders, current limits, effect outcomes and reservation accounting. The coordinator associates these with its own graph and IDs, explicitly labeled as ledger classifications. New unknown IDs remain visible and cannot escape the recovery fence. The APIs reveal no handles and grant no operations. A partial or failed listing never counts as proof of settlement. Exact mail receipt recovery still checks the recorded effect through `status.get`.

Finite queueing and I/O margins are planning allowances, not hard bounds on arbitrary contention or a remote host. A timeout still creates explicit uncertainty. Current grant inspection cannot attest worker code or make a remote host forget copied data; those existing limits remain.

## Mac handoff and limits

`bosun.easy` already republishes every `bosun/*.py` file each run. The updated timing, feature negotiation and metadata propagation reach the Mac automatically. Python/OpenSSL/TLS 1.3 and `cryptography` remain the requirements; dataclasses and math are standard library modules. No new package or system setting is needed.

The live tree identifies grants and holders, not assignment generations. The JSON retains the ledger's separate generation fields rather than guessing from grant order. The view above the caller contains holder names only, as D25 specifies. Listing is task-scoped to the run and model branches; unresolved issuance without a recoverable handle is reported as incomplete evidence rather than repaired by this read-only tool.

## Requests to Purser

None for this slice. Step 23 answers the effect-time request; D25 and step 24 answer the current-grant and effect-enumeration requests. Missing features retain labeled fallback behavior.

## Changed/new files

`README.md`, `design.md`, `protocol.md`, this report; `bosun/timing.py`, `client.py`, `transport.py`, `channel.py`, `worker.py`, `workflow.py`, `lab.py`, `remote_demo.py`, `inspect.py`, `cli.py`, `fake.py`; affected socket and timing assertions in `tests/test_bosun_slice2.py` and `tests/test_bosun_slice4.py`; new `tests/test_bosun_slice5.py` and `tools/mutation_slice5.py`.
