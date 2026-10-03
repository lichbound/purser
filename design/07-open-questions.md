# 07. Decision log, open questions, risks

## Decision log

| Date | Decision | By |
|---|---|---|
| 2026-10-02 | This is a hobby project to design something completely new. | Matt |
| 2026-10-02 | "Best bits of each" is dropped as an approach. | Matt |
| 2026-10-02 | The first design question is who owns the machine. | Matt |
| 2026-10-02 | In a conflict, the user makes requests and the owner or operator must grant them. | Matt |
| 2026-10-02 | Keep the work conceptual for now. | Matt |
| 2026-10-02 | Reversible actions run under a lease; only irreversible ones need a request. | Matt |
| 2026-10-02 | Leases are pre-authorized by the owner's signed declaration and checked deterministically. Nobody grants one at the moment of action. | Matt |
| 2026-10-02 | The deciding authority must not be arguable. Agents never grant leases or requests. | Matt |
| 2026-10-02 | An owner may delegate ratification to an agent, for reversible changes only. | Matt |
| 2026-10-02 | Users and agents are granted rights by action type, scoped, and time-bound. | Matt |
| 2026-10-02 | A user's rights are tied to an authenticated session. | Matt |
| 2026-10-02 | Locking keeps the session open. Logging out or shutting down ends it. | Matt |
| 2026-10-02 | The owner, or a delegated operator, can set a maximum session length. | Matt |
| 2026-10-02 | Lock suspends authority that needs fresh authentication; running work continues. | Matt |
| 2026-10-02 | Agents can operate outside sessions, within their grants. | Matt |
| 2026-10-02 | File system auditing should be built in (raised as a goal; mechanism not yet decided). | Matt |
| 2026-10-02 | Design rule: every mechanism must collapse to nothing when owner and user are the same person. | Matt |
| 2026-10-02 | Exception to the rule: on a personal machine, a request for an irreversible action becomes a confirmation with fresh authentication. | Matt |
| 2026-10-02 | Granting scope to an agent is outside the collapse rule and stays visible. | Matt |
| 2026-10-02 | Group A of the irreversible set (eight items needing a request) is accepted as comprehensive. | Matt |
| 2026-10-02 | App state is split three ways: cache, settings, user data. | Matt |
| 2026-10-02 | User data is never reverted automatically once new data has been written. | Matt |
| 2026-10-02 | Anything unclassified is treated as user data; cache is opt-in. | Matt |
| 2026-10-02 | The owner's key must be recoverable. On a personal machine the owner sets up their own recovery at first setup. | Matt |
| 2026-10-02 | A third party can hold recovery, only by the owner's invitation, as a visible and revocable grant. | Matt |
| 2026-10-02 | Use of recovery is always recorded, restores data access as well as authority, and can carry a waiting period. | Matt |
| 2026-10-02 | Seven things an agent may never do, regardless of grant (note 05, items 1 to 7). | Matt |
| 2026-10-02 | Agents ratifying agents: a signed rule may; an agent never ratifies its own chain; an independent agent may only if the owner turns it on. | Matt |
| 2026-10-02 | App model: a program starts with only its own storage; picking is granting; anything else it can reach is a delegation. | Matt |
| 2026-10-02 | Broad delegations follow a request, grant, revoke flow like macOS PPPC, with four changes: scopes not categories, lapse when unused, narrowing on inheritance, no handle without a grant. | Matt |
| 2026-10-02 | Two tiers of delegation: narrow rides on the install lease; broad is a request. | Matt |
| 2026-10-02 | A limit on the owner: camera, microphone, and screen delegations need approval from the person present, even on a managed machine. | Matt |
| 2026-10-02 | Three levels of owner reach: alone for system state; with notice for user space; with the user's grant for human interface objects. | Matt |
| 2026-10-02 | Kiosk is a declared designation meaning "no user principal," with three guards: no user space, visible, and changing it is on the request list. | Matt |
| 2026-10-02 | Taking over a departed user's space is a recorded, request-list action. | Matt |
| 2026-10-02 | The owner can read the audit record about a user, and the user can see that it was read. | Matt |
| 2026-10-02 | Item 7 narrowed: open-ended outbound access is barred only together with a standing delegation over user data. | Matt |
| 2026-10-02 | Held leases: a lease with user data never reverts on silence. It is held until someone ratifies or declines, and a decline carries a notice period. | Matt |
| 2026-10-02 | Findings F1, F5, F7, F9, F10 from the worked example: the possible answers in note 11 are accepted. | Matt |
| 2026-10-02 | F8: the system enforces network-level destinations; services enforce finer ones and are trusted to. | Matt |
| 2026-10-02 | Rules S1 to S7 for services acting for a caller (note 05). Matt wrote "s1 and s7"; read as S1 through S7. | Matt |
| 2026-10-02 | Ownership, keys, audit/rollback deletion outside retention, retention changes, trusted time, firmware, and kiosk designation are owner-only; operators cannot be delegated approval. Registered recovery remains separate. | Matt |
| 2026-10-02 | Holding an app lease preserves the app and data but does not extend background authority. Delegations keep their own expiry and revocation conditions; one bounded by the original lease deadline ends at that deadline even while held. | Matt |

## Proposed, awaiting a decision

| Proposal | Note |
|---|---|
| The owner holds break-authority, and breaking is made cheap | 01 |
| Four principals: owner, operator, user, agent | 02 |
| Ownership is a transferable grant | 03 |
| One signed declaration is the single point of authority | 03 |
| External effects are bounded by scope and provenance, not by request | 04 |
| Agents are delegations, enforced with capabilities | 05 |
| Irreversible and routine actions are covered by a signed rule, not a request | 04 |
| A lease cannot change the rules about leases | 04 |
| "Reversible" means the state lands in the versioned store | 04 |
| The three kinds of app state are told apart by location | 04 |
| The owner's key lives in the security chip; signing is a side effect of a confirmation | 03 |
| Threat model: promises per adversary, and answers to gaps G1 to G7 | 13 |
| Remaining approval-matrix rows, operator approvals inside a signed envelope, and the request execution protocol | 16 |
| Delegation lifetimes: explicit session survival, standing-entitlement dependencies, and finite post-ratification authority; the held-lease expiry rule is accepted | 17 |
| Policy evaluator: four outcomes, operator-envelope limits, exact fresh authentication for broad grants, and deterministic precedence | 18 |
| Capability and service protocol: object identity, bounded transfer, live dependencies, shared quotas, commit ordering, and external uncertainty | 19 |
| Service prototype brief: nine acceptance tests, independent observation, and vulnerable controls | 20 |
| Separate authority and data keys, recovery epochs, tested recovery setup, and explicit limits on offline audit and delay | 22 |
| Trusted time: elapsed deadlines, uncertainty intervals, affected-permission pauses, and no resurrection through clock or snapshot rollback | 23 |
| Working names: Bracken with a known software collision, and Ternstead for further exploration; no naming decision made | 24 |
| Update trust: verified candidates, separate effect approval, current authority across rollback, and explicit migration compatibility | 25 |
| Storage: bounded allocation, protected records, pruning within existing rules, readable independent backup, and cache-classification limits | 26 |
| Compatibility: private instances, explicit host bridges, and a ledger of authority escapes | 27 |
| Retained output restrictions: keep a private task's output ceiling across expiry, copies, helpers, and restart; investigate G12 | 28 |
| Everyday workflows: trusted recent reactivation, bounded backup jobs, task-specific assistants, and clear review queues | 29 |
| Trusted input and lock: exact effect binding, protected surfaces, device onboarding, remote origin, and honest key-exposure claims | 30 |
| Adversarial paper traces: nine sequences and falsifiers; check scope before soliciting authentication and share policy budgets across grant issuance | 31 |
| Action vocabulary: resource-specific operations, actual effects, destination precision, and versioned service semantics | 32 |
| Authority state: one logical derivation, separate durable runtime facts, currentness across recovery, and explicit offline-fork limits | 33 |
| Enforcement map: logical trusted responsibilities, invariant evidence, route closure, and distinct assurance labels | 34 |
| Program identity and app storage: per-user/task domains, verified launch context, mutable scripts, and nested resource trust | 35 |
| Audit and undo: publication contributors, anchored history, visible audit delivery, and conflicts with later edits | 36 |
| Complete service transaction: concrete authority/resource inventory, interruption points, partial outcomes, and tested-claim limits | 38 |
| Authority transitions: explicit pending removal, monotonic grant invalidation, post-ratification issuance, and distinct preparation/execution origin | 39 |
| Crash accounting: durable attempt intent, conservative uncertain effects, evidence for reservation release, and deadlines at actual handoff | 40 |
| Authority contexts: separate task/tool permissions, protected task origin, explicit transfers, and limits on inferring human intent | 41 |
| Access classification: domain/route predicates, explicit recursive picks, all-resource composition, and context-wide grant-combination checks | 42 |
| Workflow review: three reader cards, real responses rather than invented usability scores, and an exact-release interaction recommendation | 44 |
| Recurring work: finite overall authorization, per-occurrence cardinality, shared pools, bounded catch-up, and distinct stop/cancel semantics | 45 |
| Object scopes: stable identity versus version, live-root membership, explicit alias creation, and save-new conflict handling | 46 |
| Ownership handoff: recipient binding, data disposition, fresh recovery, local epoch change, inherited-base trust, and outside-account limits | 47 |
| Effect normalization: reject ambiguity, bind actual parameters and recipient/version identities, and keep approval/execution interpretation consistent | 49 |
| Remote work: scope local revocation, distinguish remote cancellation/status, bound control routes, and avoid unsupported global cascade claims | 50 |
| Policy integration: protected facts, invariant-aware validation, stable outer issuance, and error semantics beyond a generic engine's Allow result | 51 |
| Private-output interface: compatible local viewing, capture/clipboard/accessibility routing, exact release, and separate live-sharing questions | 52 |
| Principal graphs: separate operator grants, immutable bounded ancestry, cascading loss, and common-agent-ancestor exclusion for ratifiers | 53 |
| Sessions/resume: distinct session contexts, interface consent subjects, verified suspend/hibernate continuity, and checks before restored effects | 54 |
| Private backup/restore: compatible archival routes, authenticated restriction/content association, coverage, quarantine, and outside-secret limits | 55 |
| Prototype on Linux and log every workaround | 06 |
| No separate authorization step at login; authentication activates existing grants | 08 |
| Session properties (how and how recently the user authenticated) feed the deterministic check | 08 |
| Attribution is stamped on each file version, not kept in a separate log | 09 |
| Writes always attributed; reads recorded when access is granted | 09 |
| The audit record is append-only, tamper-evident, and can be copied off the machine | 09 |
| A user can always see what is recorded about them and who read it | 09 |
## The next questions

The expanded pass is synthesized in [note 37](../reviews/37-research-focus-2026-10-03.md). It recommends a bounded service claim and names which stronger guarantees need separate mechanisms. The detailed backlog below remains useful for reviewing individual proposals.

Work resumed 2026-10-02 after the pause following reviews 14 and 15. Matt accepted the owner-only boundary in note 16 and the held-lease expiry recommendation in note 17. He then authorized continued conceptual exploration through the current usage allowance, including name ideas. New design choices remain **Proposed**; that invitation is not recorded as individual acceptance of every recommendation.

1. **Review the proposed defaults.** [Note 18](../proposals/18-policy-evaluation-contract.md) recommends bounded operator approvals, owner-only changes to approval power, and exact fresh authentication for broad grants. G1 and G3 now have specified proposals beyond the accepted owner-only boundary.
2. **Review the service boundary.** [Note 19](../proposals/19-capabilities-and-service-commits.md) specifies object handles, forwarding, shared limits, and commit ordering. [Note 17](../proposals/17-delegation-lifetimes.md) distinguishes session provenance from live background dependencies; held leases no longer extend background authority.
3. **Choose the claim for a hostile owner.** New gap G8 in [note 13](13-threat-model.md): user consent is enforced within a trusted base, but an owner who can replace that base may bypass it. Stronger protection requires a different trust boundary.
4. **Prepare the service experiment when the project leaves the conceptual stage.** [Note 20](../proposals/20-service-prototype-brief.md) supplies nine acceptance tests. Choose concrete peer binding and confinement before building; a model alone is not security evidence.
5. **Recovery and time:** review [note 22](../proposals/22-keys-and-recovery.md) and [note 23](../proposals/23-trusted-time.md), including G9's background-key exposure and G10's limits on recording offline recovery. They specify contracts, not a chosen cryptographic or hardware mechanism.
6. **Review the platform vocabulary and access predicates.** [Note 32](../proposals/32-action-vocabulary.md) names operation families; [note 42](../proposals/42-access-classes-and-composition.md) proposes narrow/broad classification and resource composition. The concrete vocabulary, kept-access rules, and predicates remain unaccepted and unimplemented.
7. **Updates and storage:** review [note 25](../proposals/25-updates-and-rollback.md) and [note 26](../proposals/26-storage-pressure-and-backup.md). G5 and G7 now have proposed contracts; they still need concrete mechanisms and tests. G11 records the cache-classification limit. Continue with peripherals (G4), compatibility escape routes, and ordinary human workflows.
8. **Names can wait.** [Note 24](../proposals/24-name-shortlist.md) now records broader collisions, Bracken's provisional appeal, and the new candidate Ternstead. Fourth OS remains the working title.
9. **Test the retained-copy counterexample before strengthening confidentiality claims.** [Note 28](../proposals/28-retained-output-restrictions.md) proposes a persistent output boundary. The current rule against simultaneous standing private-data and unlimited outbound grants does not alone prevent later disclosure of copies.
10. **Read the ordinary tasks and trusted-input contract together.** [Note 29](../proposals/29-everyday-workflows.md) keeps routine work familiar; [note 30](../proposals/30-trusted-input-and-lock.md) specifies what evidence a protected human operation needs. G2 and G4 have proposals, not proven mechanisms.
11. **Choose the recovery currentness claim.** [Note 33](../proposals/33-authority-state-and-freshness.md) distinguishes protected same-device continuity from an offline restore onto new hardware. A self-contained older backup cannot prove that it contains the newest revocation or consumption state; G13 records the possible fork.
12. **Review managed notice and departure.** [Note 29](../proposals/29-everyday-workflows.md#proposed-notice-contract) proposes durable subject-visible notices and explicit takeover of operational entitlements. It does not yet establish how a departed person can read later records after work access ends.
13. **Classify the protected update path.** [Note 25](../proposals/25-updates-and-rollback.md#what-counts-as-an-ordinary-update) preserves A7 for boot-chain state and recommends initial owner review for enforcement-core changes. The actual component vocabulary and resulting confirmation frequency remain untested.
14. **Compare actual candidate boundaries.** [Note 48](../reviews/48-enforcement-foundation-comparison.md) researches Windows/Linux host containment and capability primitives without selecting a foundation. Its questions require actual isolation and effect evidence, not a platform label.

## From the reviews in notes 14 and 15

**Proposed** response retained from the earlier review pass. "Not yet done" below records that pass; the current packets and questions above show subsequent progress.

### Note 14

A strong review of the current state. Its main point is right: this is now a whole security architecture, and the list of things that must be trusted has been growing faster than the rules that govern them.

New points it raises that the notes did not already have:

| # | Point | Response |
|---|---|---|
| 1 | Put G1 into a single authority matrix, and add recovery keys, trusted-time rollback, and the kiosk designation to the owner-only rows. | Agree. First item above. |
| 2 | The notes disagree about delegations that outlive a session. Finding F3's possible answer (note 11) says they need a trusted confirmation. Note 12 says narrow background delegations ride on the install lease with no one asked. Note 04 says a grant that outlives its *lease* is a request-list action. | Agree, this is a real inconsistency. Proposed rule below. |
| 3 | "Picking is granting" needs its edge cases written down: read or write, one file or a whole folder, links, replacement races, recent files, handing access on. | Agree. Not yet done. |
| 4 | The prototype must be hostile, and must test revocation and expiry of queued work, and replay of a provenance chain. | Agree. Adopt its five tests as the prototype brief's pass/fail criteria. |
| 5 | Define when authority is checked and rechecked for work that is queued or part-way through an external action. | Agree. New open question. |
| 6 | External actions need bounds beyond destination: amount, rate, time window, and a preview for high-impact commitments. | Agree. Notes 05 and 13 said scope bounds where, not how much. This says what to add. |
| 7 | Recovery and trusted time need actual key and time designs. G6's fallback (treat expiries as passed when time can't be trusted) can lock a machine out. | Agree, including the criticism of G6. |
| 8 | Storage pressure is now a policy problem, because held leases favour keeping things. Needs quotas, reserved space, and a pruning order. | Agree. Note 04 had this as a one-line open question. |
| 9 | State the managed-machine promise plainly: honest, reviewable owner control, not a private area for the user. | Already decided that way (note 12). The notes should say it in one sentence, as a promise. |
| 10 | The compatibility tier is the likely route by which ambient authority returns. Track every escape hatch. | Agree. Not yet addressed anywhere. |

Where to weigh it differently:

- **Its effort figures are guesses.** They are useful for scale, not for planning.
- **Its sequence is long for a hobby project.** Authority matrix, evaluator, three traces, envelope specification, invariant register, glossary, and requirements ledger, all before anything runs. The first worked example found ten gaps in one sitting, so paper artifacts do pay. But the matrix, the evaluator, and the prototype brief carry most of the value. The registers can wait.

### Note 15

The source file for this review is no longer present in the project as of the resumed work on 2026-10-02. The response below is retained as part of the design history.

Adds little. Nearly every item restates something already in the notes:

- Its five concerns are gaps G1, G5, G4, and G3 from note 13, plus stranded user data, which was resolved by held leases (note 04) before the review was written.
- Three of its four recommendations (consent for human interface objects, the app model, tiered delegations) are already decided. The fourth is note 13's possible answer to G1.
- Its four push-backs are the push-backs from note 10.
- Its next steps are from note 10, note 13 (G5), and a kiosk designation that is already decided.

It is not independent support for the answers to G1 and G5, because it repeats the answers proposed in note 13.

### Proposed rule for delegations that outlive a session

Earlier proposal retained as context. [Note 17](../proposals/17-delegation-lifetimes.md) develops it and records the accepted held-lease expiry rule; [note 18](../proposals/18-policy-evaluation-contract.md) supplies the newer proposed authentication checks.

| Case | Rule |
|---|---|
| Narrow delegation (the program's own data) | Created at install, under the lease. No one is asked. Until the lease is ratified it ends with the lease. After that, the owner's declaration caps how long it can run. |
| Broad delegation | A request, with fresh authentication on a personal machine (gap G3). |
| Created while nobody is logged in | Not possible. Creating a delegation takes a person in a session or a rule the owner signed. |
| Note 04, group A item 8 ("a grant that outlives the lease that created it") | Applies only before ratification. It stops a leased program from giving itself something permanent. |

## From the first assessment (note 10)

**Proposed** response to the review dated 2026-10-02.

Corrected in the notes already, because the review was right and the fix was small:

- Note 05: naming destinations bounds where data goes. It does not prevent misuse of a named destination.
- Note 09: versioned storage makes attribution cheap, not free.
- Note 04: a lease expiry reverts system state and settings; user data stays, pending review.
- Note 05: the never-list is now labelled by kind (invariant, bound, policy).

Suggested order for the review's "next design packet":

| Order | Artifact | Why this position |
|---|---|---|
| 1 | Worked example: one human change and one agent task, from declaration to lease expiry | Done 2026-10-02. See note 11. |
| 2 | Threat model: assets, adversaries, and what is promised for each (prevent, detect, recover, attribute) | Drafted 2026-10-02. See note 13. |
| 3 | Prototype brief for provenance across a shared service, with pass/fail criteria | Drafted in note 20; still conceptual, not a build |
| 4 | Glossary and action taxonomy | Core terms defined in note 18; full taxonomy remains open |

Not yet addressed:

- The trusted base: firmware, the security chip, the boot chain, and update roots sit beneath the owner and can override the owner's policy. This is the "is the vendor a fifth principal" question (note 02) in sharper form.
- "Recovery restores access to data" (note 03) depends on key design that hasn't been done. A waiting period also needs an answer for an owner with no working device.
- External actions that are correctly attributed and still harmful: purchases, messages, print jobs. Scope bounds where; it doesn't bound how much.
- Note 01's incumbent snapshot rests mostly on news coverage. It is context, not a foundation, so this is the lowest priority.

## Collected questions and their current disposition

The initial backlog is no longer wholly open. This table preserves its subjects while pointing to the accepted boundary or current proposal. **Specified** here means written on paper, not demonstrated.

| Subject from the initial backlog | Current disposition | Remaining question or evidence |
|---|---|---|
| Operator approval outside an envelope | **Proposed:** deny; notes 16 and 18. Owner-only actions are **Decided**. | Accept the remaining operator rules and define any concrete envelope |
| Multiple operators and nested agents | Narrowing and cascading loss are **Decided**; note 53 proposes graph mechanics and a sibling-ratifier guard. | Accept the proposed independence boundary, choose admission limits, and prove protected graph identity |
| Vendor as a fifth principal | Notes 13, 25, and 48 distinguish platform/supply trust from owner approval. | Choose the supported trust boundary; a vendor signature does not itself authorize an effect |
| Owner keys and recovery | Recoverability and invited third-party recovery are **Decided**; note 22 separates key roles. | Select reviewed mechanisms; reconcile independent offline recovery with the accepted recording goal |
| Ownership transfer and an inaccessible owner | Note 47 specifies handoff versus registered recovery versus fresh reset. | Verify recipient acceptance, preservation, trusted provisioning, and recovery continuity |
| Declaration versus data | Note 33 specifies policy, current authority, consumption, records, and data as distinct state. | Demonstrate coherent updates and recovery without reviving old authority |
| Audit readers and owner reach | Owner read and subject-visible audit read are **Decided**; user-space notice and interface consent are **Decided**. | Implement protected read notices; departed-user access remains open in note 29 |
| Audit retention, cache, and temporary files | Notes 26 and 36 specify retention/admission and attribution costs. Owner-only retention changes are **Decided**. | Choose finite defaults and prove record durability; namespace classification does not establish semantic data value |
| Lock, sleep, hibernate | Lock preserving the session and suspending fresh-authentication work is **Decided**. Note 54 proposes distinct sessions and verified resume continuity. | Accept the resume policy; prove currentness, elapsed deadlines, isolation, and key availability on a concrete mechanism |
| Background handoff | Agents outside sessions within their grants are **Decided**. Notes 17 and 45 propose explicit continuation and schedule dependencies. | Select finite lifetimes, renewal interaction, and key-access profile |
| Operation types and irreversible set | Group A is **Decided**; notes 32, 42, and 49 specify a proposed vocabulary and effect interpretation. | Validate composed effects, protected updates, and service-specific semantics |
| Migration and destructive revert | Notes 25, 26, 36, 39, and 46 specify compatibility, preservation, pending removal, and conflicts. | Show crash-safe admission and reversal on concrete storage mechanisms |
| Lease duration, pruning, emergency actions | Notes 23, 26, and 39 specify bounds and transitions; Group A still requires its accepted route. | Choose durations and retention defaults. An emergency label grants no bypass |
| Automatic classification | Protected action/resource facts can drive deterministic rules; note 51. | Do not rely on an app's description of reversibility, value, or harmlessness |
| Agent never-list and service scope | Seven bans and S1–S7 are **Decided**, note 05. | Demonstrate actual enforcers and all reachable authority routes, notes 34 and 41 |
| Readable scope and work already in progress | Notes 29 and 44 supply paper tasks; notes 19, 40, and 50 separate local stop from external uncertainty. | Run an unfamiliar-reader review and later observe actual effect boundaries |
| A new kernel | **Open.** Notes 06 and 48 compare ingredients without choosing a foundation. | Establish a bounded contract on an actual candidate before drawing a general OS conclusion |

## Known risks

These apply to the design as a real platform. For a hobby project they are context, not blockers.

1. **Applications.** A useful security model still needs useful software. Compatibility can restore broad authority through files, network, devices, and privileged helpers. Note 27 requires those bridges to be explicit; the project has not measured workload coverage.
2. **Maintenance.** Drivers, app adapters, trusted services, recovery, and updates all need continuing work. A hobby project can choose a limited hardware/workload profile. No platform-wide staffing or cost estimate has been established.
3. **Owner attention.** Defaults and bounded operators must reduce routine management. They cannot delegate the accepted owner-only actions. The frequency of protected update confirmations is still uncertain; notes 25 and 44 make that a usability question to test.
4. **Preservation costs.** Versioning alone does not make migration safely reversible. Data-format compatibility, space reservations, later edits, and crash recovery need the contracts in notes 25, 26, 36, and 40. The size of Group A also depends on the actual effect vocabulary.
5. **Service enforcement.** A host platform's confinement ingredients do not by themselves prove live expiry, caller attribution, shared budgets, or closed alternate routes. Note 48 researches candidates; feasibility remains untested, rather than established as impossible on a named platform.
6. **Strengthened claims.** Persistent private outputs, globally current recovery, and protection against a replaced enforcement base require additional mechanisms and assumptions. A promising bounded service result would not automatically establish these stronger desktop guarantees.
