# 37. Research focus after the expanded design pass

**Proposed assessment — 2026-10-03.** The expanded packet remains conceptual. It supplies contracts, hostile paper traces, and evidence requirements; no security mechanism has been implemented or tested.

The concept is still promising. Its strongest manageable question is whether one shared service can preserve a caller's bounded authority through queuing, helpers, revocation, and commit. A whole desktop should be the later ambition, rather than the evidence assumed by that question.

## The smallest claim worth demonstrating

> A confined hostile caller and worker cannot make a mediated service read or publish an unauthorized system object, substitute another caller's authority, or dispatch more than the current shared policy budget permits.

Add explicit scope: one authority manager, one versioned store, defined service routes, and one externally observed dispatch boundary. The trusted resource and fine-scope enforcers are named. Their independent compromise is not silently included in the hostile-worker claim.

This claim already covers useful failure modes: confused deputies, copied admission decisions, replay after restart, grant expiry, root revocation, and quota reset through forks or repeated issuance. Notes 18 to 20 and 31 give its contract and falsifiers.

## Be precise about which part of a service is hostile

The file/resource enforcer is trusted to check the current caller. The application worker and queue can be hostile and try to forge, omit, or broaden their proofs. The worker must have no alternate raw route to the protected store or receiver.

A service interpreting its own recipient or amount vocabulary is trusted for that interpretation under the decided S3 rule. Test malicious arguments against that enforcer, but do not claim that compromising the enforcer still preserves its semantic guarantee. Separately show its admitted resource ceiling and potential misuse.

Where a shared process can hold unrelated privileged handles, a worker split or another actual isolation boundary may be necessary. Keeping a provenance variable in ordinary mutable application memory is not protection from that application. The exact mechanism is unselected; the paper contract should force this decision rather than conceal it.

## What should remain outside that first claim

| Topic | Current conceptual result | Why separate evidence is needed |
|---|---|---|
| Persistent private-output restriction | Counterexample and conservative domain proposal, note 28 | Every store, transfer, and output route must participate; a network-only test is insufficient |
| Recovery and currentness | Key roles and explicit offline limits, notes 22 and 33 | Reviewed cryptography, hardware continuity, and independent freshness are separate from one service path |
| Real trusted time | Interval contract, note 23 | Device drift, suspend, power-off, bootstrap, and provider assumptions need real mechanisms |
| Trusted input | Exact effect and origin contract, note 30 | UI/input isolation and authenticator binding cannot be proved by an ordinary dialog |
| General compatibility | Bridge ledger, note 27 | Each workload may need another trusted adapter or an unavailable host boundary |
| Full storage recovery | Allocation/retention/backup contract, note 26 | Crash durability, dishonest cache classification, and hardware loss remain distinct |
| General desktop usability | Paper tasks, note 29 | Someone unfamiliar with the model must understand the scope and consequences |

Deferring these mechanisms does not waive the accepted owner, data, or consent rules. It narrows what a particular experiment could honestly demonstrate.

## The next conceptual work should reduce uncertainty

1. **Specify one complete service transaction.** Include its authority basis, trusted enforcer, peer binding requirement, resource identity, policy pool, irreversible boundary, and crash outcome. Reject any unresolved route that could carry broader authority.
2. **Exercise three ordinary tasks on paper with another reader.** Document reopen, unattended backup, and a stopped assistant task. Ask the reader what continues, what ends, and what cannot be undone. Confusion is a design result.
3. **Choose a recovery claim.** Independent offline restoration is useful but permits stale/forked views and unrecorded secret use. A stronger globally current or delayed path requires an indispensable gate and its availability cost.
4. **Decide whether private-output persistence is essential to the first product claim.** If it is, include note 28's stronger boundary and reduce the supported workflow accordingly. If not, state the retained-copy limit plainly.
5. **Calibrate the host mechanism before choosing a foundation.** The revised note 06 lists candidates and their limits. A raw file descriptor or a process group is not automatically an expiring delegation.

These are concept decisions and evidence questions. They do not authorize a build or select a kernel.

[Note 38](../../docs/proposals/38-complete-service-transaction.md) now instantiates the first question as a complete paper transaction. Its logical authority inventory and failure behavior are specified; concrete peer binding, isolation, durability, and encoding are still unselected.

Notes [39](../../docs/proposals/39-authority-state-transitions.md) and [40](../../docs/proposals/40-crash-and-consumption-contract.md) now tighten transitions and interruption outcomes. [Note 41](../../docs/proposals/41-authority-contexts-and-human-intent.md) adds G14: a delegated worker in a broader tool must be isolated from that tool's unrelated genuine permissions. The narrowed service claim already requires this separation between callers; a general mixed-app claim needs additional evidence.

## Where those five questions now stand

| Question | Progress in the renewed pass | What remains |
|---|---|---|
| Complete service transaction | Note 38 instantiates it; notes 39, 40, 46, 49, and 51 tighten transitions, durable intent, scope membership, interpretation, and rule errors. | Concrete isolation, currentness, storage, and dispatch evidence |
| Three ordinary tasks | [Note 44](../../docs/proposals/44-paper-workflow-review.md) supplies reader cards and a separate answer key. Note 45 distinguishes stopping a schedule from cancelling one occurrence. | An unfamiliar person has not answered the cards. Author-generated answers are not a usability result |
| Recovery claim | Notes 22, 33, and 47 distinguish independent recovery, local epochs, handoff, and inherited-base trust. | The recommendation is to state local recovery limits plainly. The accepted always-recorded recovery goal still needs reconciliation with independently usable copied secrets |
| Persistent private output | Notes 28, 52, and 55 cover stores, human interfaces, and archival/restore routes. The walkthrough recommends this as a longer-term boundary while keeping the first service experiment smaller. | This recommendation is unaccepted; route closure, compatible viewing, accessibility, recovery coverage, and actual usability remain untested |
| Host foundation | [Note 48](../../docs/reviews/48-enforcement-foundation-comparison.md) compares source-backed host containment and capability primitives. | No foundation is selected. Its platform ingredients have not been configured or tested for this contract |

The renewed pass also made two limits more explicit. [Note 50](../../docs/proposals/50-local-authority-and-remote-work.md) separates enforceable local stop from a provider's cancellation claim. [Note 25](../../docs/proposals/25-updates-and-rollback.md#what-counts-as-an-ordinary-update) keeps boot-chain changes on the owner-only path and leaves the resulting confirmation frequency open.

[Note 53](../../docs/proposals/53-delegation-graphs-and-ratifier-independence.md) now proposes graph/admission limits and excluding sibling ratifiers under a common agent ancestor. [Note 54](../../docs/proposals/54-sessions-and-resume.md) proposes session isolation and checks before restored workers regain effect routes. Neither supplies implementation evidence or changes the accepted rules by itself.

Further paper work should resolve a contradiction, clarify an observable effect, or simplify the reader's model. Repeating the same invariants under more headings would add volume without increasing confidence.

The most useful next conceptual evidence is an actual response to note 44's three cards from someone unfamiliar with the architecture, followed by a decision about the recovery guarantee. The remaining stronger-route packets should constrain that decision rather than turn into an assumed list of implemented features. Leaving the conceptual stage remains Matt's choice.

## What would change my recommendation

Continue if the narrowed service claim can be enforced and the three ordinary tasks remain understandable. Extend cautiously if only a restricted native workload passes.

Narrow the project to a useful authority environment or research demonstrator if broad compatibility keeps restoring ambient rights. Reconsider the core model if legitimate service work requires an unbounded trusted component whose authority cannot be separated from hostile callers.

Do not abandon it merely because the ingredients have prior art. A coherent integration can be valuable. Do not justify a general OS merely because the policy tables look coherent either.

## Reading path and working name

Start with [the concept assessment](21-concept-assessment.md), [the evidence map](../../docs/proposals/34-enforcement-and-evidence-map.md), [the service brief](../../docs/proposals/20-service-prototype-brief.md), and [the everyday tasks](../../docs/proposals/29-everyday-workflows.md). Consult the longer packets for a specific boundary.

**Bracken** remains an aesthetic favorite with a known software collision; **Ternstead** is a new candidate to explore. The broader screen now sets Kith aside and treats Stillpoint as inspiration. [Note 24](../../docs/proposals/24-name-shortlist.md) records the evidence and its limits. Fourth OS remains the project name until Matt chooses otherwise.
