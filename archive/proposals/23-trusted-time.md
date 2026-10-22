# 23. Trusted time without a whole-machine lockout

> **Filed in the archive 2026-10-21:** Accepted D7. Elapsed-time safeguards exist; a trusted time source and hardware continuity remain W08.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D7). Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** A contract for expiry, session age, waiting periods, and rollback. It refines G6 in [the threat model](../../docs/design/13-threat-model.md) and the uncertainty rule in [the evaluator](18-policy-evaluation-contract.md). No clock implementation has been chosen.

## Three different things called time

| State | Purpose | What changing it must not do |
|---|---|---|
| Display time | Calendar, timezone, human-readable dates | Extend a grant or reset a quota |
| Deadline time | Establish whether authority has started or expired, including elapsed absence | Treat an unmeasured power-off interval as zero |
| Authority epoch and durable ordering | Distinguish current grants, revocations, recovery, and commit order | Resurrect an old grant when a snapshot is restored |

A display clock is not an authorization clock. A monotonic counter is not necessarily a clock that measures time while the machine is off. A later timestamp is not proof that a declaration is the current one.

The TPM 2.0 specification, revision 1.83, describes Clock as advancing while the TPM is powered, and Time as resetting when its circuit is powered again. Clock also has a safety indication and reset conditions. Therefore a generic security-chip clock does not by itself establish how long a machine was switched off. That is a design inference from [the published clock structures](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-2-Structures.pdf), not a claim about every device's capabilities.

## Deadlines must say what they measure

Recommended default: a grant for one hour means one hour of elapsed time, including sleep or power-off. Otherwise turning off the computer can preserve an expired grant indefinitely.

A session-bound permission can instead end on a session event. A maximum session age adds an elapsed-time condition to that session. Short confirmations and commit tickets should also have a boot or session identity, so a restart cannot replay a supposedly fresh confirmation.

Within a boot, use a trusted monotonic source whose suspend behavior is specified. Across an interval that source does not measure, obtain a trustworthy elapsed-time anchor or treat the affected deadline as uncertain. Do not silently convert elapsed-time permission into powered-on-time permission.

### Relative age can be known while the calendar is uncertain

**Proposed precision — 2026-10-03.** Tag each deadline with its clock domain and evidence type. An absolute calendar cutoff needs a justified calendar interval. A fresh boot-local grant can instead have a relative elapsed-duration bound, provided the trusted counter's continuity, drift, and suspend behavior establish that duration.

Unknown UTC does not automatically make every short relative duration unknowable. A thirty-minute task created now can remain bounded by a sufficiently trusted local elapsed source and this boot identity, even while calendar synchronization is unavailable. It must still pass all other authority, transport-identity, and pool dependencies. A daily quota or older schedule with an absolute end can remain paused.

A boot-local grant cannot be replayed after restart. If its elapsed source missed a sleep interval, pause its affected rights until the real elapsed bound is established; do not subtract only the counter's measured powered time. Neither a counter nor a new password proves the validity of an older persistent permission across unmeasured absence.

Fresh authentication may establish a new session or new boot-local authority where current policy independently permits it. That is not repair of the old deadline, revival of a revoked grant, or proof that a spent calendar-window allowance is fresh. Record the new authority basis and any additional allowance explicitly.

Whether sleep and hibernate keep a session open is still **Open** in [note 08](../../docs/design/08-sessions.md). Whichever session policy is selected, it cannot make an unmeasured absence disappear from a maximum-age condition.

## A clock can be uncertain without being false

Represent trusted deadline time as an interval: current time is believed to be between `lower` and `upper`, under a named source and error assumption. If no finite upper bound is supported, keep it unknown; do not invent one.

For expiry `E`:

| Evidence | Authority result |
|---|---|
| `upper < E` | Expiry condition passes |
| `lower >= E` | Expired; equality counts as expired |
| The interval crosses `E`, or has no supported upper bound | Pause this time-dependent authority until its validity can be established |

For an activation time `N`, require `lower >= N`. Passing either time condition does not establish any other permission. Recheck both at commit, along with revocation and the live parent chain.

An expired grant does not become valid again if a later estimate moves backwards. Expiry and revocation are durable events. An uncertain grant can resume only if new evidence establishes that it remains valid and no durable invalidation occurred.

This replaces the earlier suggestion to treat every deadline as passed whenever trusted time is unavailable. Uncertainty pauses affected authority; it does not permanently expire every grant or prevent unrelated local work.

## Where the evidence comes from

The owner approves the time trust configuration. Operators may diagnose faults, and services may obtain samples within that configuration; neither may choose a weaker source to gain authority. The accepted owner-only boundary covers changes to trusted time and its authority effects.

A network anchor must be bound to a fresh exchange, the device's current epoch, and a local observation. Replaying an authenticated old sample must not restore old authority. Its error model must account for delay, oscillator drift, and the source's own reliability.

Authenticated network time protects messages; it does not make every estimate exact. RFC 8915 explicitly describes asymmetric packet-delay attacks that cryptography alone cannot prevent. This proposal consequently requires an uncertainty bound, rather than treating a valid authenticator as proof of perfect time. See [RFC 8915, section 8.6](https://www.rfc-editor.org/rfc/rfc8915.html#section-8.6).

The bootstrap problem remains: certificate verification can itself depend on time. A concrete design must specify pinned trust, a retained anchor, or another justified bootstrap mechanism. Falling back automatically to unauthenticated time is not an acceptable repair.

## Rollback is not time travel

Application rollback may restore files and configuration. It must not restore the effective revocation state, consumed external-action budgets, completed confirmation tickets, or an older authority epoch.

If trusted state may have been rolled back, the evaluator cannot prove which authority is live. Pause the affected persistent grants and use the registered owner recovery path to establish a new epoch. This is a proposed recovery behavior, not evidence that an ordinary snapshot store supplies anti-rollback protection.

The implementation will need an explicit durability and anti-rollback mechanism. A signed old declaration proves who signed it, not that it is current. Protecting against the owner replacing that mechanism is the separate G8 boundary.

An owner-approved clock correction may repair estimates. It cannot erase expired or revoked events. Any desired renewed permission is a new authorization, with new identity and visible scope; agents cannot use correction as self-extension.

## Operation during a fault

| Situation | Recommended behavior |
|---|---|
| Calendar or timezone changes | Change presentation; leave authority unchanged |
| A valid session has no maximum-age or absolute-time dependency | Continue otherwise permitted local work |
| Fresh boot-local relative grant has sufficient elapsed evidence but UTC is unknown | Continue within its local duration and all other valid dependencies; do not infer a new calendar-window quota |
| A session has a maximum age whose validity is uncertain | Pause dependent authority; show why reauthentication alone cannot repair the clock evidence |
| Background grant crosses an uncertain expiry | Pause future reads, writes, and dispatches covered by that grant |
| A queued send expires before dispatch | Deny dispatch; retain its prepared draft as data if storage policy permits |
| A rate window cannot be located reliably | Pause actions requiring that window; never reset consumed quota to zero |
| Recovery has a waiting period | Require evidence of elapsed time at its indispensable gate; do not use an adjustable display date |
| A fresh owner needs local access during an outage | Allow a new bounded, boot-local authorization only if the recovery or standing policy independently permits it; never relabel the old grant as valid |

Fault messages should identify the affected job and condition: "Backup is paused because its permission deadline cannot be checked." They should offer a concrete repair path and preserve the last successful work. They should not ask the user to accept an unspecified security bypass.

## Audit and evidence

Record commit order and authority epoch even when calendar time is uncertain. Store the time interval and source status with the event rather than fabricating an exact wall-clock timestamp. Ordering and attribution can remain useful without an exact date.

The next paper tests should cover power-off beyond expiry, suspend near a deadline, a backwards display-clock edit, replay of an old authenticated anchor, snapshot restoration after revocation, and a correction that would otherwise revive an expired grant. Each needs a positive control showing unaffected work still proceeds.

Add a UTC outage with a valid fresh relative grant, and an unmeasured suspend interval for that same profile. The first should preserve eligible work; the second must not treat the missing interval as zero. These expected outcomes distinguish calendar uncertainty from elapsed-duration uncertainty.

A simulated clock can establish the contract's consistency. Hardware tests must separately establish drift, suspend behavior, reset handling, and durability. A selected time provider and a security chip are ingredients, not a proof.
