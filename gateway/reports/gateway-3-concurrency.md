# Gateway step 3 report — concurrency

**2026-10-15.** The broker was single-threaded. One peer sending half a message could stall everyone for up to 2 seconds, and every race in the tests was a forced ordering. This step makes it handle real parallel requests, and checks that every guarantee still holds under them.

## Result

211 tests pass, on three consecutive full runs. The 10 concurrency tests also passed ten times in a row on their own.

## What changed

- **One thread per connection.** Each connection waits for a message to start with no time limit, then must deliver the rest within 2 seconds. A stalled or slow peer now only holds up itself.
- **One lock around broker state.** Checks and commits run under it. A request **releases it at every pause point and while waiting for a receiver's acknowledgment**, as note 40 requires. The final check before a send and the transmission itself stay together under the lock, so a revocation can't fall between them.
- **Receiver replies are routed by ID.** One reader thread hands each acknowledgment to the request waiting for it, so concurrent sends never take each other's replies.
- **Pauses block only the paused request,** so the race tests now run with real parallelism instead of a nested event loop.

## A bug found in earlier phases: lost updates

Before restructuring, I tested a suspicion. A write paused between recording its intent and publishing, and a second write to the same document slipped in. **Both writes, which expected the same version, landed.** The second writer's update was silently built on. No earlier test raced two writers at that point, and real concurrency would have made it happen by accident.

**The fix.** A write now reserves its document from intent until publish. Another writer that finds it reserved gets a version conflict, exactly as if the first had already published. A vulnerable control (`no_write_reservation`) shows the test catches the lost update.

## What was tested

| Test | Result |
|---|---|
| A peer stalls mid-message | Others answered in under 0.5s |
| A receiver takes 1.5s to acknowledge | Other peers answered in under 0.5s. The send is accepted within a long window, and uncertain (later reconciled) past a short one |
| 20 sessions each try 3 sends at once against a shared budget of 5 | Exactly 5 delivered; the rest `budget_exhausted`; pool spent 5, reserved 0 |
| 16 parallel sends, half to a recipient the receiver refuses (late) | Every reply matches what happened to its own message; 8 delivered, 8 refused |
| One operation ID from 12 connections at once | One delivery |
| 12 parallel writes, all expecting version 1 | Exactly one lands; the rest conflict |
| Second writer during a paused write | Conflict; the `no_write_reservation` control loses the update |
| Six sessions sending while every grant is revoked | Every delivered message is an accepted decision; deliveries equal accepted replies; nothing left reserved; no session succeeds after it first sees `revoked` |

**Planted bugs.** Four bugs were planted in the concurrency logic:

- broker methods unlocked;
- the acknowledgment awaited while holding the lock;
- the write reservation released before publish;
- receiver replies not routed by ID.

The first and third were caught at once. **The second and fourth weren't, at first, and both were gaps in the tests, not in the gateway.**

- **The lock test was too lenient.** It measured after a short sleep, inside a short acknowledgment window. It now uses a long window, so a held lock would block others for over a second.
- **The replies were too uniform.** Every reply was "ok", and the test receiver answered in order, so misrouting was invisible. The receiver now refuses one recipient and answers those refusals late, so replies arrive out of order and mismatches show.

## Limits

- **One lock** serializes all checks and commits. That's correct, but it caps throughput. No performance numbers have been taken.
- **No limit on connections or threads.** A flood of connections is an availability problem the prototype doesn't address.
- **The test receiver handles messages one at a time.** A slow receiver delays other *sends*, though not reads or anything else. That's the receiver's limit, not the gateway's.
- **Reconciliation runs only from the control channel,** so two reconciles can't race. The broker still rechecks that a send is uncertain before settling it.
