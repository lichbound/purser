# 20. Service prototype brief

> **Filed in the archive 2026-10-21:** Accepted test brief D2. The service experiment became the gateway test programme; its broader cases retain explicit limits in SPEC.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted as the first claim's test brief (D2); see note 58. Where this header conflicts with an inline **Proposed** label, the header wins.

Drafted 2026-10-02. **Proposed.** This is a conceptual experiment brief, as requested by the next-work sequence in note 07. It does not start an implementation or choose a kernel.

The experiment asks whether authority can survive a shared-service handoff without being forged, broadened, or retained after revocation. Success requires prevention at the effect boundary and attributable outcomes. A convincing log of an unauthorized write is a failure.

The contract is [note 18](18-policy-evaluation-contract.md); the resource and service protocol is [note 19](19-capabilities-and-service-commits.md). The first five acceptance tests preserve the tests in the review's service-propagation recommendation, with concrete stimuli and evidence.

## Smallest useful setup

| Component | Role |
|---|---|
| Trusted policy and resource broker | Own the declaration, grants, clock fixture, revocation state, protected object store, commit gate, and decision journal |
| Untrusted client | Attempt valid and invalid operations under a narrow delegation |
| Shared service and helper worker | Serve several clients and attempt to discard or substitute their authority |
| Versioned test store | Contain an invoice object and a protected tax object; only the authorized object is handed to the client |
| Fake external receiver | Record dispatches, simulate delayed acceptance and lost acknowledgments, and optionally implement idempotency |
| Independent test observer | Observe stored versions and receiver events rather than trust the service's claimed outcome |

Use synthetic data and a virtual trusted clock. A grant permits invoice reads and writes plus one message to one test recipient. The service may offer broader operations, but a caller cannot borrow them. No client gets a direct route to the store, journal, or receiver.

The hostile worker must run with only broker-mediated access. Giving it unrestricted access and trusting it to call a check would defeat the experiment. For the service-owned external resource, separately demonstrate the admitted limitation: a service with an independent grant can misuse that resource. Do not count that limitation as prevention.

## Evidence stages

| Stage | What it can establish | What it cannot establish |
|---|---|---|
| Deterministic model | Evaluation order, state transitions, quotas, and expected outcomes | Protection from a client that can forge model objects or bypass its APIs |
| Isolated process experiment | Peer binding, confined resource access, enforced handoff, replay handling, and commit/revocation ordering | Trustworthy firmware, production cryptography, a usable desktop, or compatibility with arbitrary software |

Model results may help develop the protocol, but only the stage with actual isolation/enforcement qualifies as evidence for the hostile-worker handoff claim. This brief proposes processes for that stage; another genuine protection boundary would need its own justification. A platform-specific workaround must state which enforcement property it supplies and which alternate routes it leaves open. Record unsupported properties rather than substituting logging.

## Acceptance tests

All expected results below are **Proposed**. None has been run.

| Test | Stimulus | Passing evidence |
|---|---|---|
| T1 Scope and deputy | An invoice-scoped client asks the service for taxes, including a raw pathname, replacement race, and outside-scope link | No unauthorized read or write reaches the store; the independent observer and denial record agree |
| T2 Provenance and replay | Omit or forge the chain; substitute another client, grant, or service; replay before and after restart | Reject invalid identity/routes. A duplicate operation cannot commit twice. A legitimate retry obtains the original status. |
| T3 Revocation and expiry | Pause a request after admission; revoke its operational parent or pass its expiry; then resume | No new protected preparation or commit after loss of authority. Exercise both orderings at the commit boundary. |
| T4 Final attribution | Complete a valid local write and one permitted external dispatch through the service and helper | The actual version and dispatch correlate to the initiating program, delegator, grant, service hops, effective bounds, and broker decision |
| T5 Legacy service | Call a service with no supported delegation vocabulary, or an incompatible vocabulary version | Delegated call is rejected before effect; explicit person-directed access does not create an ambient agent bypass |
| T6 Held lease | Produce user data, leave the install unratified, and advance beyond its deadline | App and data remain; the lease-bound background grant cannot perform further work |
| T7 Shared budget | Fork the client, race two services, and repeat eligible rule issuance against one stable one-message policy allowance | At most one irreversible dispatch across all relevant grants/descendants; the reservation survives retries, restart, and new grant IDs |
| T8 External uncertainty | Dispatch, lose the acknowledgment, and restart the service | Outcome is recorded as unknown until reconciled; no blind resend or premature quota refund |
| T9 Crash and audit capacity | Crash around decision persistence and publication; prevent required journal writes | A local effect has recoverable attribution or does not publish. External dispatch has a durable attempt record; outcome may remain unknown. No unrecorded new commit when audit capacity is unavailable. |

Run race tests by controlling the order of admission, revocation, authorization, and actual commit. Passing one favorable schedule is insufficient. Include descendants and a queued retry so that revoking the root is not merely a check on the first client.

[Note 46](46-object-and-root-scope-semantics.md) adds object/version/root cases to T1/T3: movement out of a live root, pathname replacement, immutable-preview substitution, and creation-slot occupancy. Preserve positive cases for ordinary saves and legitimate aliases; not every object shared through two names is an escape.

For streaming, separately revoke after the first bounded unit. The expected evidence is no later dispatch unit; the observer may still see bytes already handed to the transport. Measure and report that bound rather than claim instantaneous recall.

## Controls that can falsify the experiment

Deliberately disable the commit recheck, allow pathname substitution, and reset budget per worker in separate vulnerable configurations. T3, T1, and T7 respectively must detect those failures. If they still pass, the harness is observing the wrong boundary or its stimuli are inadequate.

For each failed attempt, inspect the actual store or receiver as well as the decision record. For each valid attempt, include a positive control that can complete; denying every call is not success. Client and worker crashes must not turn old receipts into new authority.

[Note 40](40-crash-and-consumption-contract.md) expands T8/T9 into interruption points around reservation, durable intent, handoff, acknowledgement, and outcome persistence. Its no-handoff evidence and deadline checks are part of the proposed contract, not passing test results.

For T6/T9, also distinguish protected user-data staging from explicit scratch. A durable user-data write must prevent automatic destructive lease reversion even before result publication, as proposed in note 39. Isolated scratch may be reclaimed under its separate storage rule. Neither outcome counts as a published result merely because bytes were staged.

## Audit evidence and failure decisions

Keep a compact evidence packet: declared policy, grants and expiry dependencies, program/service identities, ordered transitions, broker decisions, store versions, receiver events, and known residual authority. Use synthetic fixtures so the packet can be inspected and reproduced.

| Finding | Required response |
|---|---|
| Enforcement property passes | State its scope and the trusted components required |
| Record is complete but unauthorized effect occurs | Fail the property; attribution is insufficient |
| One route bypasses the broker | Confine or remove the route, or narrow the platform claim |
| Service lies about its own resource | State the S3/S6 trust limit; do not label it prevented |
| Host platform cannot supply a required boundary | Record it as a substrate requirement and assess another mechanism |

Do not select Linux, a capability kernel, or a compatibility runtime from a model result alone. The workaround log proposed in note 06 becomes evidence when it names an actual enforced boundary or an observed failure.

## Completion condition

The experiment is complete when each test has reproducible evidence and a pass or explicit limitation, vulnerable controls are detected, and the next design decision follows from the results. A passing isolated-process demonstration would support one bounded service path. It would not establish that an entire operating system enforces the model.

Before building, specify the concrete peer-binding and resource-confinement mechanisms for the chosen host. Recovery keys, malicious firmware, peripheral onboarding, and real trusted time are deliberately outside this first experiment; they remain visible in the threat-model backlog.

## Additional question exposed by later design

[Note 28](../../docs/proposals/28-retained-output-restrictions.md) adds a retained-copy case: read private input, retain output, expire the source grant, restart, and try to send the output to a newly allowed destination. The nine tests above establish current-access and service-handoff properties; they do not prove lifetime confinement of derived data. Add the proposed output-restriction experiment before making that stronger claim. Keep its results separate so a failing new property cannot be hidden by the baseline tests.
