# Bosun first slice validation

**2026-10-16.** This slice implements the client-only direction authorized by Matt in the first-slice brief. All source changes are under `Orchestrator/`. Purser was being changed independently at the same time; Bosun used only public wire operations and its explicit compatibility profile.

## Result

The fixed report graph, SQLite ledger/outbox, recovery, result verification, attempt replacement, stop, explicit demo CLI and standalone signed TLS client are implemented. Human approvals are requested and relayed without human signing credentials. Forthcoming object views, write operation IDs and requester-budget semantics are feature-gated.

The runtime remains a research slice. The CLI is simulated. A real automated worker transport, discovery, sandboxing and production deployment are outside this slice. Interface gaps and exact proposed requests are in [README.md](../README.md#requests-to-purser).

## Evidence

- Unit/model tests inspect the service's actual object versions, pools, revocations and receiver records, independently of Bosun's scheduling claims.
- A crash is injected after every outbox insertion, followed by closing and reopening the actual SQLite ledger while retaining the independently running service model. Each resumed run produces one mail and one new version per output.
- Additional crashes after service execution and before receipt distinguish safely replayable sends/idempotent writes from ambiguous baseline writes and grant issuance.
- Lost replies, acknowledged uncertainty, subsequent revocation, checked status settlement, stale attempts, false completion, digest mismatch, stop acknowledgment loss and unknown bootstrap grants have explicit cases.
- An independent TLS listener verifies signatures over exact request bytes, connection challenges and sequences. Tests cover reconnect, wrong pins, peer substitution, replay, framing limits, explicit future-field gating and worker-generated enrollment keys.
- The real Purser broker is launched as a separate TLS process. Five separately signed sessions execute the full baseline graph. Its file store contains the expected report and unchanged inputs, and an independent receiver logs exactly one mail before acknowledgment. The shared policy pool is spent once. Broker stop is acknowledged. No gateway implementation module is imported by Bosun's harness.
- The CLI is exercised across separate run/status/resume/stop processes and retains one simulated delivery. This does not establish power-loss-safe persistence of the fake environment snapshot.

## Vulnerable controls and planted bugs

The fake has named controls for peer binding, narrowing, scope, shared budgets, liveness, replay, pins and writes. Bosun has controls for result checking, generation checking and the durable outbox. Tests demonstrate the attack on the disabled control and refusal on the normal build. The optional requester-pool profile additionally demonstrates the older approval-budget escape and the intended corrected behavior.

The planted-bug runner first requires a passing unmodified suite. It then plants each bug alone, requires a test assertion failure rather than a collection error, and restores the source in `finally`:

1. Accept unchecked results.
2. Admit stale generations.
3. Skip the durable outbox.
4. Treat uncertain delivery as accepted.
5. Widen a worker's write scope to its input.
6. Allocate a new send ID on retry.
7. Record stop without revoking.
8. Exercise approval without the requester-budget contract.
9. Ignore the artifact digest.
10. Accept a wrong certificate pin.
11. Replay an ambiguous derive.
12. Forget an acknowledged uncertain outcome after revocation.

All twelve were caught. The unmodified baseline passed before every mutation sweep. Logs and machine-readable results are retained in ignored `.runtime/mutations/`.

The final suite contains **61 passing tests**. Three consecutive complete runs passed in **24.97 s, 29.28 s, and 29.18 s**, with no skipped tests. Each includes the real-gateway integration using Purser's real elapsed clock. These are the Bosun suite results, not a claim to have rerun the separately maintained gateway suite.

The real-clock integration exposed a practical derivation issue: using all the parent's reported remaining time can exceed its deadline after the request's transit and durable-outbox work. Bosun now leaves a five-second margin and pauses near expiry. A delayed-call model test checks that behavior. Broker checks remain authoritative if latency exceeds the margin. Invalid UTF-8 input pauses the text workflow without sending.

## Limits and handoff

Ordinary grants constrain actual scope; Bosun's scheduling ledger does not enforce authority. A compromised coordinator can misuse its source grants. Reading an exact version verifies bytes, not producer attribution. Baseline version restrictions and automatic recovery of non-idempotent mutations remain limitations. Worker generations are an honest-coordinator check backed by actual revocation, not a new broker fence.

Next integration work should settle the listed Purser interfaces, then establish a remote worker transport that keeps keys at their holders. Reuse the tested client and recoverable commands; do not add hidden retries or route unsupported fields around the gate. Shared repository handoff/specification files were left to the Purser maintainer under Matt's directory-isolation instruction.
