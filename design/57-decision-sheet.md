# 57. Decision sheet — 2026-10-03

**For Matt.** Note 07 has about 55 rows waiting on you. This sheet reduces them to **12 decisions**, plus **three batches** that cover every other row. Each item has a recommendation. Mark each one Accept, Reject, Defer, or Change, with a word or two if you like. A session will update note 07 and the affected notes from your marks.

Nothing here is decided until you mark it.

## How the batches work

Most pending proposals follow from a few larger choices, or aren't needed yet. So instead of judging 55 rows, you judge 12 and then approve three dispositions:

- **Foundations batch:** older proposals that the design has used as settled since the first session. Accept them together.
- **Working spec batch:** detailed service-contract notes. Adopt them as the spec the prototype will test, not as decisions. They are expected to change once there are results.
- **Deferred batch:** not needed for the first claim. Park them, with no further work, until something calls for them.

---

## The 12 decisions

### D1. What is this project building first?

**Recommendation: an agent authority layer on an existing OS. A full OS stays the long-term ambition.**

The new part is how authority is handed to software, carried through services, and checked. That can run on top of Linux. A full OS adds drivers, compatibility, and hardware work that every review calls multi-year.

If accepted, compatibility, firmware, and update-chain work move to the deferred batch. If rejected, nothing changes, but the scale estimate in note 14 still applies.

Notes: 01, 06, 14, 21, 37. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D2. What is the first claim to prove?

**Recommendation: note 37's narrowed claim.** A confined, hostile caller and worker cannot make a shared service:

- read or publish something it wasn't authorized for,
- borrow another caller's authority, or
- spend beyond a shared budget,

even across queues, restarts, and revocation.

This is one claim that can be tested. The privacy, recovery, trusted-time, and compatibility claims are explicitly separate.

Notes: 20, 34, 37, 38. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D3. How is software authority enforced?

**Recommendation: capabilities, rechecked where the effect happens.** A program holds unforgeable handles to specific things. The handle carries its expiry and what it depends on. It is checked again at the moment of the write or send, not just when the request is accepted. A log of a delegation without that check doesn't count as enforcement.

Notes: 05, 19. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D4. What can an operator approve?

**Recommendation:** an operator approves only inside an envelope the owner has already signed. Anything outside it goes to the owner. Changing who can approve is owner-only: the lease envelope, adding or widening operators, and managing recovery holders.

Without this, an operator could widen policy just by approving an exception. This is a managed-machine feature. It doesn't exist on a personal machine unless you invite an operator, so it passes the collapse rule.

Notes: 16, 18. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D5. What counts as "broad" access, and how is it approved?

**Recommendation:**

- Decide narrow versus broad by *how* the access was granted and *what it reaches*, not by the app's description or how small the access looks.
- On a personal machine, a new or widened broad grant needs fresh authentication tied to that exact grant.
- A rule you signed earlier can still create its named, bounded grants without asking again.

This fits your decision that granting scope to an agent stays visible. The cost is one confirmation per new broad grant, never per use.

Notes: 18 (G3), 42. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D6. How long does delegated authority last?

**Recommendation:**

- Scope and lifetime are separate checks.
- Whether a grant survives logout is settled when it is created; nothing gets it later by default.
- Recurring work, such as a nightly backup, has a finite overall period with bounded runs inside it, not "until I revoke it."

This stops a stream of short grants from adding up to a permanent one. The cost: a long-running job needs renewing now and then.

Notes: 17, 45. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D7. What does a deadline measure?

**Recommendation:** elapsed time, including sleep and power-off. When the clock can't be trusted, work that depends on a deadline pauses rather than being treated as expired. Entering a password doesn't fix an untrusted clock.

Otherwise, turning the machine off would keep an expired grant alive forever.

Notes: 23. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D8. What does recovery promise?

**Recommendation: amend one existing decision.** You decided that use of recovery is always recorded. That can't hold for someone holding a copy of the offline recovery material. They can decrypt copied data without ever going through the system.

Proposed wording: *"Recovery through the system is always recorded. Copied recovery material can be used outside it, and the system can't record that."*

The other recovery recommendations:

- Default to immediate offline self-recovery.
- After a restore, old grants never wake up. Recovery starts a fresh authority period, and you choose what continues.

Notes: 22, 33, 47 (G9, G10, G13). ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D9. What privacy can the first version promise?

**Recommendation: promise only current access.** The design limits what a task can read and send *now*. It can't stop a task from keeping a copy and leaking it later under a looser grant (G12).

The stronger "private task compartment" in note 28 stays a long-term research goal, and notes 52 and 55 move to the deferred batch.

The alternative is to make the compartment part of the first claim. That means a much larger experiment and a narrower supported workflow.

Notes: 28, 52, 55. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D10. Must an assistant inside an app be separated from the app?

**Recommendation: yes, wherever the assistant's narrow scope is promised.** An invoice assistant inside an editor must not be able to use the editor's other open documents. If it can, the task scope is decoration (G14).

This forces assistants into their own execution context, and that is part of what D2 tests.

Notes: 41. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D11. What happens if the owner replaces the system itself?

**Recommendation: limit the consent guarantees to an unmodified trusted base.** The system refuses silent owner grants over the camera, microphone, screen, input, and clipboard. An owner who installs hostile firmware or a hostile core can get around that, and the design says so plainly (G8).

Protecting users from an owner who controls the hardware would need an independent trust anchor. That is out of scope for a hobby project.

Notes: 13. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

### D12. What does "the declaration is the single point of authority" mean?

**Recommendation: one consistent way of deciding authority, not one file.**

- Your signed declaration sets policy.
- Runtime facts are kept separately but are protected and must be current. These are live grants, budgets already spent, revocations, and expiries.
- Rolling back to an old declaration never brings back a revoked grant or a spent budget.

Notes: 03, 33. ☐ Accept ☐ Reject ☐ Defer ☐ Change: ____

---

## Batch A — Foundations (recommend: accept as a group)

The design has treated these as settled since the first session. Accepting them makes the labels match reality.

| Proposal | Note |
|---|---|
| The owner holds break-authority, and breaking is made cheap | 01 |
| Four principals: owner, operator, user, agent | 02 |
| Ownership is a transferable grant | 03 |
| The owner's key lives in the security chip; signing is a side effect of a confirmation | 03 |
| External effects are bounded by scope and provenance, not by a request each time | 04 |
| Routine and irreversible actions can be covered by a signed rule rather than a request | 04 |
| A lease cannot change the rules about leases | 04 |
| "Reversible" means the state lands in the versioned store | 04 |
| The three kinds of app state are told apart by where they are stored | 04 |
| No separate authorization step at login; session properties feed the check | 08 |
| Attribution is stamped on each file version; writes are always attributed; reads are recorded when access is granted | 09 |
| The audit record is append-only, tamper-evident, and exportable; a user can see what's recorded about them and who read it | 09 |
| Threat model and its answers to G1–G7, as a working document | 13 |

☐ Accept batch ☐ Accept except: ____ ☐ Reject batch

## Batch B — Working spec for the prototype (recommend: adopt as working spec, not decisions)

These notes spell out how the service path should behave in detail: transitions, crash handling, scope edge cases, request interpretation, and policy errors. They are the details that note 20's tests will exercise. Deciding each one now would be premature, and the prototype results should revise them.

Proposed new status label: **Working spec**, meaning adopted for testing and expected to change.

| Notes | Subject |
|---|---|
| 19 (details beyond D3), 38 | Service envelope, commit ordering, one complete transaction |
| 31 | Hostile paper traces and falsifiers |
| 32, 49 | Action vocabulary and interpreting requests the same way at approval and execution |
| 34 | Who enforces each claim; evidence labels |
| 39, 40 | Authority state changes; crash and partial-completion accounting |
| 46 | Object, version, and folder scope edge cases |
| 50 | Local stop versus remote cancellation |
| 51 | Policy-rule inputs and error handling |

☐ Adopt as working spec ☐ Decide individually instead ☐ Defer

## Batch C — Deferred (recommend: park, no further work)

Not needed for the first claim. Each stays readable. None gets new sessions until you pull it back in.

| Notes | Subject | Why deferred |
|---|---|---|
| 22 (beyond D8) | Key roles, recovery ceremony details | Needs specialist crypto review; D8 sets the promise |
| 25 | Updates and rollback | Full-OS concern under D1 |
| 26 | Storage pressure and backup | Matters once there is real storage |
| 27 | Compatibility tiers and bridge ledger | Full-OS concern under D1 |
| 30 | Trusted input and lock | Needs a real UI and input stack |
| 35 | Program identity and app storage | Follows the host chosen at build time |
| 36 | Audit and selective undo | Useful, but outside the first claim |
| 47 | Ownership handoff and reset | Managed-machine lifecycle |
| 52, 55 | Private output in the UI and in backups | Follow D9 |
| 53 | Multiple operators, sibling-ratifier rule | Enterprise; agent ratification is off by default anyway |
| 54 | Several sessions, suspend, resume | Needs a concrete session mechanism |
| 06, 48 | Linux prototype and choosing a foundation | Revisit when you decide to build |
| 24 | Name | Wait until there's something to name |

☐ Defer batch ☐ Defer except: ____

## Not decisions

- **Notes 29 and 44** are exercises. The next step is for you to walk someone unfamiliar with the project through note 44's three cards and write down their answers.
- **Leaving the conceptual stage** stays your call. If you take it, review 56 recommends starting with tests T1, T3, and T7 from note 20.

## After you mark this

A session will:

1. record the outcomes in note 07's decision log;
2. update the status labels in the affected notes;
3. add the Working spec label to the README key if you adopt Batch B;
4. check the accepted proposals against the collapse rule and label any that fail as enterprise;
5. start the distilled spec from review 56.
