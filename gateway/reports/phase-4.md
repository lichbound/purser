# Phase 4 report — crashes, restarts, and the remaining tests

**2026-10-15.** Phase 4 of [note 58](../../docs/design/58-test-plan.md): T2, T4, T8, and T9, then T5 and T6. The broker now keeps all its state in SQLite. The harness can kill it with SIGKILL at any of six points and start a new one on the same state. Phase 3 was met by phase 2, as agreed.

## Result

121 tests pass under WSL2 Ubuntu 24.04, on three consecutive runs.

| Suite | Tests |
|---|---|
| Phase 0 sandbox | 2 |
| Phase 1 model, now running on the SQLite-backed broker without changes | 56 |
| **Phase 4 model: recovery, reconciliation, journal reserve** (`tests/test_recovery.py`) | 12 |
| Phase 2 process: wire, breakout, T1/T3/T7 | 33 |
| **Phase 4 process: crashes and T8** (`tests/process/test_crash.py`) | 10 |
| **Phase 4 process: T2, T4, T5, T6** (`tests/process/test_t2_t4_t5_t6.py`) | 8 |

## The nine tests from note 20

| Test | Status | Evidence |
|---|---|---|
| T1 Scope and deputy | **Passes**, with controls | Phase 2 |
| T2 Provenance and replay | **Passes** | Forged and missing handles are rejected. After a real kill and restart, replayed writes conflict, replayed sends return their original status, and nothing happens twice. Handle bindings, revocations, and elapsed time all survive |
| T3 Revocation and expiry | **Passes**, with controls | Phase 2, plus a new check between durable intent and handoff (below) |
| T4 Final attribution | **Passes** | Through client → service → worker: the version on disk names its decision. That decision names the full chain and the effective bounds. The message that arrived carries the send decision's ID, and the journal shows its outcome |
| T5 Unsupported callers | **Partly** | A frame with an old protocol version, and host paths or `../` used as object names, have no effect. There's no service-side scope vocabulary in this design yet, because the broker performs every effect. So "a legacy service" has nothing to misread |
| T6 Lease-bound authority | **Partly** | A lease-bound grant stops at its deadline, still stopped after a restart, while the data it wrote stays readable by the user. There are no install, hold, or ratify mechanics yet, so this tests only the authority half of note 17's held-lease rule |
| T7 Shared budget | **Passes**, with controls | Phase 2. Now also survives restarts |
| T8 Lost acknowledgment | **Passes** | A lost ack stays uncertain across a broker restart. Retries send nothing, the allowance isn't refunded, and reconciliation with the receiver settles it |
| T9 Crash and journal capacity | **Passes** | See below |

## Crash outcomes (real SIGKILL)

| Killed at | After restart | Retry by the restarted worker |
|---|---|---|
| `write.admitted` | Nothing recorded, nothing published | Succeeds normally |
| `write.intent` | Recorded as `not_published`; store unchanged | Succeeds as version 2 |
| `write.published` | Recorded as `published`; the version's attribution names the decision | Conflicts, so it doesn't happen twice |
| `send.admitted` | Nothing reserved | Sends normally |
| `send.intent` | `uncertain`, allowance held, nothing arrived | Returns `uncertain`, sends nothing. Reconciliation: never arrived, so the allowance is released |
| `send.handed` | `uncertain`, allowance held, message arrived | Returns `uncertain`, sends nothing. Reconciliation: arrived, so the allowance is spent |

After every crash, each published version maps to a write decision in the journal. No version is ever unattributed.

## Checking that the tests can fail

I planted seven bugs in the recovery logic, one at a time. Each was caught by 2–4 failing tests:

- Recovery assumes every write intent was published.
- Recovery refunds sends that crashed.
- Reconciliation ignores the receiver's answer.
- No final check between intent and handoff.
- The clock resets when the broker restarts.
- Revocation records get no protected journal space.
- Uncertain sends are refunded on a guess.

## What phase 4 surfaced

1. **Phases 1 and 2 had a revocation that could go unrecorded.** When the journal was full, `revoke` still took effect but wrote nothing, because it shared capacity with everything else. Authority shrank, but the record of it was lost. The journal now keeps a protected reserve for revocations, outcomes, and recovery records, as note 40 asks. New effects are refused before that reserve is touched.
2. **The phase 1 broker skipped a check that note 40 requires.** It checked authority before recording a send's intent, but not again before handing it off. A revocation in between would have let the send go out. The broker now checks at the handoff. If authority is gone, it cancels the send, and because the check itself proves nothing went out, it releases the reservation. This has its own vulnerable control.
3. **The dispatch ID should be the broker's decision ID.** Using the caller's operation ID at the receiver would let two unrelated callers collide. The decision ID is unique, and it also links the receiver's log straight back to the journal, which is what T4 needed.
4. **The store records which decision produced each version.** That is what makes write recovery exact: after a crash, the broker can tell whether a recorded intent was published by looking for its decision ID in the store.
5. **Crash safety costs availability, as note 40 predicted.** A crash between intent and handoff leaves the allowance locked until the receiver answers a reconciliation query. With a receiver that can't answer, it stays locked. That is the intended trade-off: never risk a duplicate. It also means a person could see an unused allowance that the machine won't release on its own.

## Limits

- **A process crash isn't a power cut.** SQLite runs with `synchronous=FULL`, but the store files aren't fsynced, and nothing here simulates losing the disk cache.
- **A crash *inside* a single version's publish is untested.** Rename ordering means a half-written version should never be visible, and recovery cleans up temporary files. But no test stops the broker between those two renames.
- **Reconciliation trusts the receiver's contract.** The fake receiver remembers everything forever. A real one's answer is only as good as its own idempotency guarantees.
- **The broker is still single-threaded,** so all races are forced orderings.
- **T5 and T6 are partial,** for the reasons in the table.

## Where this leaves the D2 claim

For one mediated service path on Linux, with a trusted broker that performs every effect, the experiment supports the claim as stated in note 37. Confined hostile callers and workers couldn't:

- read or publish outside their scope,
- use another peer's authority, or
- spend beyond a shared budget.

That held across queues, pauses, races, revocation, expiry, crashes, and restarts, and every vulnerable control was caught.

It doesn't show that a real service can work this way. Here the "service" is a puppet holding a broad handle. That's the next question.

## Next: phase 5

Write the results note in `design/`: what the D2 claim now rests on, what it doesn't cover, and which accepted decisions the evidence supports or strains. Then decide between the two directions note 58 leaves open:

- **A real service.** One with its own logic, such as a summarizer that reads, writes, and sends on a caller's behalf. It would test whether useful work fits the brokered-effect model.
- **Phase 6.** A real AI agent fed prompt-injected input as the hostile client.
