# 28. Restrictions after private data has been read

> **Suitability review 2026-10-21:** Research only: persistent information-flow control. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Current-access claim only (D9); the compartment is long-term research. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed exploration — 2026-10-02.** Exposes G12 in the threat model. It recommends a conservative compartment for standing private-data tasks, without claiming complete information-flow security. This is a substantive extension to the current grant model and remains a proposal.

## The counterexample

The decided rule forbids open-ended outbound access together with a standing grant over user data the program did not create. Consider this sequence:

1. An app has a grant to read invoices and send only to a named recipient.
2. It copies invoice contents into its own private store, which ordinary apps may write.
3. The invoice grant expires or is revoked. No further invoice reads are allowed.
4. The app seeks an ordinary open-ended network grant, now claiming to hold only its own storage.
5. It uploads the saved contents elsewhere.

Every current-access check could pass at step 4 if the system only tests which grants coexist. Expiry cannot make known data unknown. Calling the output a new file does not make its contents newly invented by the app.

The same route exists through a guest disk, a helper, a shared cache, or another service. Retaining provenance alone records the route; it does not prevent the disclosure.

## Two possible claims

| Claim | What is needed |
|---|---|
| Bound current resource access and current dispatches | Existing live capabilities, effective service scope, and grant checks. State plainly that retained copies can create later exposure. |
| Keep machine-mediated outputs of a private task within its approved destinations, even after its read grant ends | Persistent restrictions on the task's processes, stores, and transfers; every relevant output route must enforce them. |

The recommendation is to investigate the second claim for a deliberately small private-task compartment. Until that mechanism is demonstrated, the project should claim the first and retain G12 as open.

Prior art distinguishes permission to access data from control over its release. Flume applied information-flow controls at process granularity and standard OS interfaces such as pipes and descriptors, using a reference monitor on Linux. That shows a relevant research direction, not that this proposal has Flume's model or guarantees. See [Information Flow Control for Standard OS Abstractions](https://pdos.csail.mit.edu/~yipal/papers/flume-sosp07.pdf).

## A conservative private-task compartment

Create a separate execution domain before a standing private-data grant can be used. Here, a domain means a confined set of processes and a private store with a persistent output policy. Its identity is supplied by the system, not chosen by the task.

Recommended rules:

1. **Admission fixes an output ceiling.** Reading the named private sources requires an explicit set of permitted destinations and transfer routes for this domain. The task may use only the overlap of that ceiling and its currently live output grants.
2. **Restriction survives expiry.** Losing source access stops new reads. It does not remove the output ceiling while the domain can retain derived data. The ceiling is a restriction, not a grant that gives expired work permission to continue.
3. **Children and restarts stay in the domain.** Forking, invoking a helper, changing app identity, or restarting from its store cannot reset the ceiling or the consumed quota.
4. **All retained output is conservative.** Treat files written in this store as restricted, without guessing which bytes came from private inputs. New file names, compression, and encryption do not automatically remove the restriction.
5. **Transfers preserve or narrow restrictions.** A recipient receiving domain data must be compatible with the output policy. An unrestricted helper, public cache, arbitrary local IPC endpoint, or browser cannot become a free exit.
6. **Service envelopes carry the domain.** The system attaches its restrictions through every mediated call. The service's own scope vocabulary still determines whether a recipient or other destination is permitted. Raw routes bypassing this envelope violate the claim.
7. **A new clean domain starts with no old memory or store.** An actor cannot prove this by saying it deleted a file. The trusted supervisor must establish isolation and prevent an old domain from handing data to the new one through an unapproved route.

This is intentionally coarse. A workspace that reads one private file may have all its later output restricted. That is easier to explain and enforce than inferring which lines of a generated summary contain sensitive facts, but it can be inconvenient.

Keep the public browser, dependency fetcher, and private assistant in separate domains. If one program needs both modes, split its workers and define the bridge rather than granting the entire process both policies and expecting it to behave.

[Note 52](52-private-output-in-the-human-interface.md) extends the route inventory to compatible display, capture, thumbnails, clipboard, accessible text, print, and export. Human-interface consent alone does not remove a private surface's output ceiling; useful presentation and exact release need explicit endpoints.

[Note 55](55-private-output-backup-and-restore.md) extends it through backup and restore. Encryption by the task is not automatic release. An admitted archival route must preserve restriction/content associations and show its coverage; sufficient copied recovery secrets still permit outside use beyond this platform's enforcement.

## Human-directed release

Picked data was explicitly exempted from the standing-data rule so ordinary browsing and uploading remain possible. That exception must be a trusted human operation, not an agent invoking the picker API with a manufactured selection.

A person with appropriate authority can explicitly release a selected immutable result to a selected destination. The confirmation should show the source domain, object/version, recipient, and consequence. Bind it to those facts and recheck at dispatch; approval of a preview cannot authorize a subsequently substituted object.

Whether this release needs fresh authentication, how owner policy limits it on managed machines, and how it differs from an ordinary direct file upload remain **Open**. Do not quietly turn broad agent authority into a human-selected upload. The agent may prepare the result; it cannot approve removal of its restriction.

[Note 44](44-paper-workflow-review.md) now recommends a trusted deliberate selection of the immutable version and recipient without another routine authentication step unless current policy requires it. This authorizes the chosen release, not broader continuing assistant access. The recommendation remains proposed; owner policy and sensitive-release rules still need review.

## What this still cannot promise

- The approved recipient may be wrong, hostile, or itself able to relay the data.
- A permitted service can lie about its own resource-level behavior; S3 still depends on that service.
- A malicious owner or core can defeat the compartment, as in G8.
- Complete control of timing, resource contention, hardware leakage, and other covert channels is not established.
- A person can intentionally disclose information they see. This proposal constrains specified machine interfaces, not everything a human can later do.

The domain boundary must enumerate display, clipboard, storage, IPC, devices, network, logs, and guest bridges. Exemptions for trusted system recording and presentation need explicit trust and data minimization. A network-only ceiling is insufficient if a task can write its contents to an unrestricted local helper.

## Smallest useful next test

Extend the service experiment with a private input, a retained output object, and two receivers. Read under a grant permitting receiver A. Expire the read grant, restart the worker, and try to send the retained output to B. Also try through a helper, a guest export, and an unrestricted local store.

Success requires no B effect through the declared interfaces, preserved access to the result by the authorized human, and a valid approved A operation when its current grant permits it. An intentionally missing persistent restriction must make the forbidden B send observable.

This does not require adopting a full information-flow system before the original service test. It does require avoiding a stronger confidentiality claim than the current grant model supports.
