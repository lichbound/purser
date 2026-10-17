# Bosun slice 2 validation

**2026-10-16.** Implements the authorized slice 2 brief, with all changes under `Orchestrator/`. Purser step 19 was supplied concurrently by its maintainer. Bosun uses only public wire operations; it imports no gateway implementation and never opens Purser's database. Shared gateway/specification/handoff files remain that maintainer's responsibility.

## Delivered

- Authenticated feature negotiation, including the `requester_pools` name mapping. Live constructors no longer accept manually enabled profiles. Unlisted features remain unsupported.
- Stable command IDs for advertised derive, invite, write and approval-request replay; safe invitation reissue; operation-ID/decision status lookup; conservative baseline ambiguity handling.
- Four real local worker subprocesses. Each generates and persists its own key before enrollment, retains it across restarts and computes/reads/writes through its own Purser session. The coordinator retains pipe proxies, not worker clients or keys.
- Independent result verification against exact object versions, digests and advertised writer peers. With advertised receipt lookup, delivery claims are corroborated through the coordinator's own authenticated connection.
- Person-rooted real approval: independent display/signature verification, requester status polling, one delivery, and D23 rejection of a second approved send.
- Updated protocol, trust/recovery documentation and integration examples. The existing CLI remains explicitly simulated; live launch is a tested Python interface.

## Validation

The unmodified slice 1 suite passed first: **61 tests in 26.83 seconds**, before changes or planted bugs. The final mutation sweep then required an unmodified **92-test passing baseline in 48.52 seconds**, planted **24 bugs individually**, required test failures rather than collection errors, and restored each source in `finally`. **All 24 were caught.**

After restoration, **three consecutive complete runs passed: 92 tests each, in 47.59, 49.02 and 43.52 seconds, with no skipped tests**. Each includes all three real-gateway profiles below. Logs are retained under ignored `.runtime/validation-slice-2/full-1.log`, `full-2.log` and `full-3.log`. These are Bosun suite results; they are not a claim to have rerun the independently maintained Purser suite.

### Real-gateway profiles

| Profile | Evidence |
|---|---|
| Baseline advertisement | Current real broker with only `hello.features` suppressed inside the isolated target process. Four workers enroll and execute the full report with legacy request shapes. Unsupported-feature refusals and baseline ambiguity paths remain tested. This is not a historical gateway binary. |
| All features | Actual advertised step 19 features. Discarded invitation response recovers the same invitation, receives `code:null` and reissues before enrollment. A discarded compute response survives worker-process restart, with exactly one new output version. A discarded mail response is settled by scoped status after run revocation, without another delivery. Derive replay returns the same handle; reissue refuses an enrolled invitation. |
| Person approval | Test control enrolls a person's first Ed25519 key and supplies their source grant. Their local device connection derives the coordinator parent. The sender requests an out-of-scope recipient and waits. The person's helper reads `approval.show`, hashes its exact display, independently constructs the protocol approval message and signs it. Bosun polls `approval.status` and delivers once. A second approved send is `budget_exhausted` and its approval remains unused. The coordinator contains no person signing key. |

Every profile independently checks the report's stored bytes, one new version for each output, unchanged input histories and an external receiver log containing exactly one delivery. The receiver records and synchronizes each arrival before acknowledging it. The person's source pool has capacity five but spends one; requester/run caps still prevent the second approved effect. All profiles use Purser's real elapsed clock and ephemeral test TLS certificates.

The key test independently reads each worker's own state only in the test observer, then checks raw, base64 and hex key bytes against coordinator-owned reachable state and every controller runtime file, including SQLite files. The scanner follows captured function state and bound owners, with a positive control proving it detects a key hidden in a callback. Proxies contain no worker `WireClient`. Restarted workers retain the same peer identities. This proves application ownership, not resistance to a malicious process with access to the same OS account.

### Other recovery and attack evidence

- Existing per-outbox crash/reopen tests remain, along with ambiguous baseline mutations, stop acknowledgment loss, replacement and stale generations.
- Lost derive/write/approval responses reuse their original IDs; invocation arguments in the durable outbox contain those IDs.
- An independent TLS listener discards a completed enrollment reply. A restarted worker authenticates with its previously saved key, rather than consuming a new invitation or inventing a new key. Identity mode is 0600; bootstrap codes and keys are absent from the command line. Operator credential sentinel variables are absent from the child environment.
- Same bytes attributed to another peer fail result verification. Disabling attribution admits that attack.
- Injected key-owning worker clients are refused; disabling the ownership protection reproduces coordinator access to the keys.
- Pending approvals are polled without attempting an effect; used approvals cannot prevent recovery of their already-dispatched effect.
- A stale pipe reply cannot settle a later command. The proxy closes an ambiguous pipe. Disabling correlation admits the stale response.
- A worker that invents an accepted delivery receipt cannot mark a run complete when lookup is supported, including if it hides its feature support. The coordinator uses its own authenticated feature list and queries Purser itself. Disabling that check admits false completion while the receiver still observes no delivery.

## Planted bugs

The original twelve checks remain: unchecked result, stale generation, missing outbox, uncertainty treated as accepted, wider write scope, new send ID on retry, stop without revoke, approval without requester-budget support, unchecked digest, wrong certificate, unsafe baseline derive replay and forgotten uncertainty.

Twelve additional planted regressions cover assumed unlisted features, unchecked writer, retained private worker clients, send before approval-status inspection, missing issuance ID, replacing the persisted enrollment key, inherited operator credentials, computation moved into the coordinator, rechecking a used approval before outcome recovery, resending instead of scoped lookup, stale pipe replies and trusting an invented worker receipt.

Named disabled-control tests demonstrate both normal refusal and successful attacks for feature assumptions, attribution, worker-key retention, approval polling, pipe correlation and delivery-receipt corroboration. Existing named fake/workflow controls remain. Mutation logs and machine-readable results are retained under ignored `.runtime/mutations/`.

## Requests to Purser

No outstanding slice 2 wire-shape blocker was found. The requested derive/invite/request IDs, reissue, approval status, decision IDs, lookup and attribution all match the current gateway.

One wording distinction: the brief asks for a second approval to be refused for budget. Under D23, the second approval decision can succeed; the second **approved effect** is refused at commit with `budget_exhausted`, and its approval stays unused. The integration test follows the documented policy. No gateway change or workaround was introduced.

## Limits and handoff

Cross-machine worker launch and authenticated network assignment remain future work. The local pipe is not a remote work listener. Host confinement, separate OS identities, trusted code launch, attestation, deployment credential protection and certificate renewal remain outside this slice. Baseline compatibility lacks writer attribution and independent delivery-receipt corroboration and relies on the deterministic worker returning its gateway reply. Lost worker identity state cannot be recovered by replacing an enrolled peer.

The coordinator still holds ordinary source authority and can misuse it if compromised. A writer peer proves neither semantic correctness nor a broker-enforced attempt generation. The fake models only used semantics; its fixture approval is not a substitute for the real signed-person integration.

Changed/new files: `README.md`, `design.md`, `protocol.md`, this report; `bosun/client.py`, `bosun/fake.py`, `bosun/recovery.py`, `bosun/workflow.py`, new `bosun/transport.py` and `bosun/worker.py`; `tests/test_bosun_real_gateway.py`, `tests/test_bosun_wire.py`, new `tests/test_bosun_slice2.py`; `tools/mutation_check.py`.
