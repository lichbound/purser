# Project assessment — 2026-10-02

## Scope

This assessment reviews the project notes present on 2026-10-02. The repository contains ten numbered Markdown documents (00–09), and no source code, prototype, build plan, test suite, or Git metadata. The project describes itself as conceptual, so this is a design review rather than an implementation review. I did not independently verify the time-sensitive incumbent-OS claims and links in note 01.

## Overall read

The project has a distinct center of gravity: the machine owner defines the permitted system; users get useful agency through pre-authorized, reversible changes; and software agents receive explicit, bounded delegations with attributable actions. That is a more coherent starting point than a list of borrowed desktop features. The notes also do useful work by marking proposals, decisions, and open questions separately.

The design is not yet ready to choose a kernel or implementation stack. The biggest unresolved risk is whether the promised authority and provenance can be enforced across ordinary applications and services without either losing attribution or making routine work unusable. A small threat model and a precise model of state and authority would answer more than additional platform comparisons.

## What is working well

- **A clear design test.** The owner/user collapse rule keeps the personal-computer experience in view while still allowing managed cases to be explicit (note 02).
- **Useful separation of roles.** Owner, operator, user, and agent describe different authority relationships rather than overloading “admin” (notes 02–03).
- **A promising agency model.** The refinement from approval for every action to leases for bounded changes and requests for a short irreversible set addresses availability and approval fatigue directly (note 04).
- **Honest treatment of data migration.** The notes recognize that reverting software can strand or erase user data, and protect new user data from automatic rollback (note 04).
- **The hard technical risk is named.** Provenance through a background service is identified as a testable weak point, and the notes suggest a useful prototype to expose it (notes 05–06).
- **Good design provenance.** The decision log helps distinguish what Matt has decided from what remains a proposal (note 07).

## Recommendations, in priority order

### 1. Write a compact threat model before expanding the mechanism list

Name the assets, adversaries, trust boundaries, and guarantees. At minimum, cover a malicious or compromised app, prompt injection into an agent, a compromised operator, a stolen locked machine, a malicious peripheral, a compromised update or vendor key, and an owner who loses recovery material. State whether the goal is prevention, detection, recovery, or only attribution for each case.

This will make several current claims testable. For example, a named network destination does not prevent an agent from sending sensitive data to an authorized destination; it bounds where traffic can go. A grant that authorizes reading and writing a folder does not establish what information a write contains. Clarify the guarantees before describing scope as preventing exfiltration.

### 2. Specify the authority state machine and its precedence rules

Notes 03, 04, and 08 need one worked example from owner declaration to runtime action. Define how signed owner policy, operator proposals, user leases, agent delegations, session status, ratification, expiry, and revocation compose. State which grant wins on conflict, what happens when the owner is offline, and whether an operator can approve only within a pre-approved envelope.

The current language says the declaration is the machine’s single point of authority, while users may act immediately under leases and operators may ratify changes. That can be coherent if the declaration defines the lease envelope and policy rules, but the enforcement and record of each transition need to be explicit. Add one example covering a package install, an agent started by that package, a write to user data, and a later lease expiry.

### 3. Define the state boundary and rollback promise precisely

Separate system state, app settings, user data, cache, external state, and hardware state in a single model. For each, specify snapshot behavior, migration behavior, retention, and the user’s choices at expiry. In particular, explain what happens when a leased app update writes new user data: the note says it will not be automatically reverted, while the lease definition says a change reverts unless ratified. Make clear which part of the lease expires and which state remains pending review.

Treat “reversible” as an outcome to prove for a particular operation and destination. A package install may alter databases, trigger network writes, or update external services. A storage location alone may not establish that the operation is safe to undo. Consider making application migration an explicit transaction with a recoverable pre-migration copy and a user-visible commit/restore choice.

### 4. Narrow the audit claims to what the mechanism can establish

Attributing a file version to a session or grant is valuable, but it does not record every read, prove which input contributed to an output, capture external effects, or guarantee that a compromised machine did not suppress records before they leave the device. Separate claims for file history, access-grant events, security audit, and external-action records. Define which one is tamper-evident, when records are exported, what happens offline, and who can inspect managed-device records.

The proposed copy-on-write approach may help preserve file history, but “at no extra cost” is too strong as a general claim: metadata, indexing, retention, high-churn data, and pinned pre-migration versions all consume storage and operational effort. Keep the core proposal, but qualify its costs and add storage-pressure behavior.

### 5. Make delegation survive real service boundaries in a prototype

The first prototype should trace one delegated request end to end through a client, IPC, a shared background service, and the final file or network operation. Record the initiating agent, delegator, grant, effective scope, expiry, and service identity. Test revocation and expiry while work is queued or running. If the system cannot securely propagate a caller’s authority through the service, define whether it denies the operation or records a narrower service action.

This is a better early discriminator than selecting Linux versus a capability-native kernel from paper arguments. Keep the Linux workaround log proposed in note 06, but make the prototype’s pass/fail criteria explicit first.

### 6. Rework the “never” list into invariants and policy controls

Some entries in note 05 are architectural invariants (an agent cannot forge a human confirmation); others are policy choices (whether one agent can ratify another agent’s change); and some are underspecified (what counts as a named destination). Label these separately. For each invariant, say which trusted component enforces it and what happens if that component is compromised. Resolve whether item 8 bars all agent ratification or only ratifying another agent’s change, given note 04 allows an owner to delegate ratification to an agent.

### 7. Add a short glossary and canonical action taxonomy

Terms such as “lease,” “grant,” “request,” “ratification,” “session,” “scope,” “authority change,” and “user data” carry the design. Define them once and use them consistently. Then draft the platform action taxonomy from concrete operations, including the destination and state they affect. The notes correctly identify that action type alone is insufficient, so grants and runtime checks should express both operation and resource.

### 8. Mark external factual claims for verification

Note 01 includes a dated incumbent snapshot with several unusually specific 2026 product and ecosystem claims. Since these claims support the argument that the opportunity is timely, verify each against primary sources, add access/publication dates, and distinguish shipped behavior from announced or experimental behavior. Remove claims that cannot be substantiated. Keep this research separate from the core design so future readers can update it without reopening settled decisions.

## Pushbacks to consider

- **“Owner holds unrestricted break-authority” needs a trust boundary.** The owner’s authority is mediated by firmware, the security chip, boot chain, recovery, and update roots. Those actors may have de facto power to block, replace, or observe the owner’s policy. Name the trusted computing base and define the vendor’s role.
- **Recovery “restores access to data” is a strong promise.** Recovery can transfer authority, but encrypted data access depends on key design and backup. Specify whether recovery can unlock existing data, and what a waiting period means when the owner has no working device.
- **Session binding does not itself contain malware in an active session.** The notes acknowledge this, but session provenance should not be presented as a substitute for process isolation or least privilege. Explain how ordinary user applications receive capabilities.
- **Scope and provenance do not solve all external harm.** A purchase, API call, print job, or email can be correctly attributed and still be harmful. Decide which actions need limits, preview, confirmation, or compensation, and how those controls avoid request fatigue.
- **A conceptual project can still specify a falsifiable milestone.** “Completely new” is ambiguous between a new design and a new kernel. Keep that question open, but first define what evidence would make a prototype succeed or fail.

## Suggested next design packet

Before another broad round of prose, write three short artifacts:

1. A threat model with explicit guarantees and exclusions.
2. A worked authority/state-transition example for one human change and one delegated agent task.
3. A prototype brief for provenance across a shared service, with measurable pass/fail criteria.

Then update the open-question list by ordering questions according to which one blocks those artifacts. This should expose whether the project’s central promise is implementable before substantial effort goes into choosing a substrate.

## Review note

This is an architectural assessment of the documents present on 2026-10-02. It does not validate market assumptions, cited OS releases, legal implications of managed-device auditing, or feasibility on a specific kernel. The project is early enough that the recommendations are intended to sharpen the design, not imply that the concept has failed.
