# Bosun slice 4 validation

**2026-10-17.** Implements workload lifetime checks, bounded compute replacement, shared model allowances and read-only inspection. All session changes are under `Orchestrator/`. The separate gateway step 22 working tree is used as a subprocess target and was not edited by this session.

## Delivered

- `timing.py` centralizes the 90 s HTTP, 180 s effect and 1,200 s coordinator waits and checks both their order and coverage of the longest allowed assignment. An analyst estimate is `calls × (90 + 30) + 30`. The run includes two sequential analysts, assembly, sending, the person's 300 s approval window and setup margin. Configurations exceeding the 3,600 s cap are refused before the lab starts.
- The lab sizes source lifetimes and aggregate effect allowances from the model configuration. Assignments describe every worker handle afresh and pause with needed/remaining seconds before work starts if any cannot cover the estimate. Receipt recovery remains available after authority ends. Relative issuance bounds are frozen in the outbox so retries remain exact.
- Each analyst gets one coordinator-owned model allowance, shared down all its generation grants. Replacement and repeated manual replacement cannot reset it. Stop revokes the run, every known model generation and the model allowance roots, recovering an ambiguous allowance issuance before claiming completion.
- Recoverable worker pauses can replace a compute attempt once automatically, within `MAX_ATTEMPTS=3`. The retry hint does not establish settlement: old grants are revoked first, then the coordinator checks every assigned effect slot across all generations. Uncertainty or unavailable evidence blocks a new generation. A settled publication with a lost response is independently verified and reused in its original generation, with artifact and outbox recovery committed together. The automatic marker and generation transition are atomic. Superseded outbox commands retain their exact identities and leave the replay queue. Sender/approval pauses, exhausted limits and consumed results remain bounded.
- `python3 -m bosun.inspect --ledger ... --config ... --run ...` opens the Bosun ledger read-only and uses only the coordinator's own connection. It shows delegation recorded by the coordinator, selected versions, verified artifacts and `written_by`, step/generation/pause state, model destinations, accepted effects and unresolved reservations. Source labels distinguish ledger records, worker claims and Purser evidence. Stop returns and the live CLI prints the same inspection after revocation.

## Validation

The final mutation sweep first passed an unmodified **181-test baseline in 297.52 seconds**. **All 48 planted bugs were caught**, with source restored after each. After restoration, **three consecutive complete runs passed: 181 tests each, in 300.05, 279.41 and 301.52 seconds, with no skipped tests**. The original 162 tests are unchanged; slice 4 adds 19.

The three final runs used a fixed source snapshot under ignored `.runtime/slice4-source/`, including the gateway working-tree source, to avoid interference from concurrent gateway work. All 36 Bosun Python files were checked against that snapshot before commit. Logs are under `.runtime/validation-slice-4/full-1.log`, `full-2.log` and `full-3.log`; mutation logs and results are under `.runtime/mutations/`. These are Bosun suite results, not a claim to rerun the gateway's independently maintained suite.

An early full baseline caught redundant publication after a network disconnect; recovery now verifies and reuses the original publication atomically. The failed baseline stopped the runner before planting any bugs. No real mail was sent and only synthetic model configurations were read.

### Real processes and independent outcomes

The new tests use the real gateway subprocess through `DemoLab`, four key-owning worker subprocesses and `FakeGemini`. Store version files, the stand-in model's request log and the receiver's separate JSONL log establish the outcomes. They cover insufficient lifetime, a workload larger than the old grant cap, invalid configurations, repeated replacement without a new allowance, automatic limits surviving controller reconstruction, successful assembler replacement, a lost settled computation response, and an unresolved model call blocking replacement even after revocation. Inspector tests run its actual CLI while the mutable controller owns the ledger and confirm no ledger changes; stop retains accepted and unresolved effects.

### Planted bugs

Every new replacement rule has a named vulnerable control: `model_allowance`, `recovery_uncertain`, `automatic_limit`, `attempt_limit`, `effect_identity`, `consumed_result`; `assignment_lifetime` controls the preflight. Each paired test shows the prohibited transition or extra effect occurring with that control disabled. The existing 41 planted bugs remain in the runner, with seven new cases for these controls. A passing unmodified full baseline is required before any bug is planted, and each source is restored in `finally`.

## Remote-channel threat model

The earlier channel, key ownership and assignment boundaries remain. A worker's retry hint is untrusted scheduling input; independently queried gateway outcomes decide whether replacement is permitted. Revocation fences the old generation before status lookup, so a late admitted request cannot become a new effect after the lookup. Unknown operation IDs are safe for this transition only after that fence. No client path refunds reservations or initiates reconciliation resends.

Inspection covers IDs assigned by Bosun, not arbitrary operations invented outside its worker policy. The existing unsandboxed-worker, shared-account and attestation limits still apply. Gateway outcomes establish transport acceptance, not analytical correctness or model service success. Worker-reported descriptions may be stale and are labeled accordingly. Time estimates assume the lab's configured service timeout; socket timeouts alone do not establish an absolute execution deadline for an arbitrary provider.

## Mac handoff and limits

Copy the updated whole `bosun/` package to the Mac, or rebuild the easy-mode kit, so it includes `timing.py` and the retry-hint handling. No new key transfer is introduced. Coordinator waits default to the work estimate plus remote-setup margin; an explicit `--timeout` still bounds a demo. No new physical Mac or live-provider run was attempted.

An exhausted model allowance can make replacement futile: the replacement pauses before a new model call. Automatic recovery reuses a settled publication whose reply was lost; an unresolved publication blocks replacement. An explicit manual replacement can publish a new version when no successor has consumed the earlier result. Historical effects and versions stay visible. Older slice ledgers are inspectable without creating the additive pause or writer-evidence tables; absent historical data is shown as unavailable.

## Requests to Purser

1. **Ancestor-scoped read-only descriptions and delegation.** `handle.describe` is holder-only. The inspector can independently describe the coordinator's source/run/model pools but receives `wrong_peer` for worker-bound handles, and cannot enumerate ancestors from the source handle alone. Known effect intents do include their chain attribution. It shows recorded derivations and the last worker-reported descriptions with explicit source/staleness labels. A lineage-scoped, read-only inspection contract is needed for independently current limits and the complete delegation chain before any effect exists. Bosun does not impersonate workers, open their keys, or read Purser SQLite to fill this gap.
2. **Advertised effect timeouts and total deadlines.** Bosun shares the model lab's 90 s configuration internally. Another gateway can use different settings; authenticated timeout/deadline metadata would let the client validate estimates without a hard-coded agreement. A socket timeout must not be advertised as a total execution deadline.
3. **Lineage-scoped effect enumeration.** The inspector can query only known operation IDs. Enumeration of permitted descendants' decisions and reservations would support a complete audit, including an altered worker bypassing Bosun's assigned-ID policy. Missing decisions alone are not proof of absence.

No wire changes are implemented here. Step 22's D24 behavior is compatible: a revoked uncertain HTTP effect remains an unresolved reservation, and inspection does not resend it.

## Changed/new files

`README.md`, `design.md`, `protocol.md`, this report; `bosun/timing.py`, `bosun/inspect.py`, `bosun/client.py`, `bosun/easy.py`, `bosun/lab.py`, `bosun/ledger.py`, `bosun/recovery.py`, `bosun/remote_demo.py`, `bosun/transport.py`, `bosun/worker.py`, `bosun/workflow.py`; `tests/test_bosun_slice4.py`; `tools/mutation_check.py`.
