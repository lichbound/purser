# 63. Purser gateway and Bosun orchestration review

**2026-10-16. Review requested by Matt.** Matt subsequently named the planned orchestration service **Bosun** (D21) and selected the remote report workflow as its first implementation target (D22). [Note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) develops the plan and interface recommendations. Architectural recommendations remain proposed; no gateway behavior changed. The current specification and decisions remain authoritative.

Purser has a coherent core and a credible practical purpose: make delegated software work bounded, revocable, and accountable. Its strongest near-term opportunity is a useful workflow that exercises those properties against real services. The same model could support agent orchestration and, later, authorization for operating-system services.

The central uncertainty has shifted from whether the rules can be enforced in the experiment to whether people can express useful tasks through them without granting excessive authority or facing constant approval requests. The recommended next experiment combines a remote worker, approval from another device, and one real integration. Planning and scheduling should remain separate from the trusted broker.

## Core concepts and contribution

A task receives bounded authority, delegates smaller portions, spends from shared limits, and loses access when its grant or an ancestor ends. The gateway performs effects, checks current authority before handoff, and records outcomes that survive a crash.

Four concepts carry most of the value:

- **Authority belongs to a task.** A grant can describe selected resources, operations, recipients, deadlines, and allowances for one piece of work.
- **Delegation preserves limits.** Splitting work among agents preserves the original scope and shared consumption pools.
- **Authorization remains live until handoff.** Admission does not entitle queued work to act after revocation or expiry.
- **Uncertainty survives failure.** An interrupted send remains an unresolved commitment with its allowance reserved.

The time model also makes a useful distinction: estimates can end authority, while a wait that grants authority requires measured time. Recovery cannot become faster merely because the clock jumped forward.

Delegation, attenuation, and credentials bound to keys have substantial prior art, as [review 62](62-prior-art-delegated-authority.md) recognizes. Fine-grained transaction permissions also appear in [OAuth Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396.html). Purser's strongest contribution is their integration with execution: shared consumption, durable intent, effects built and checked by the gateway, final checks, and settlement after failures. Establishing industry-wide novelty would require a wider comparison with transaction systems, workflow engines, and deployed gateways.

## Current evidence

The [step 13 report](../../gateway/reports/gateway-13-http-tool.md) records 438 passing tests. The evidence includes hostile processes, independently observed outcomes, vulnerable builds, planted bugs, concurrency, and process crashes. Those results establish the bounded claims in [SPEC.md](../../SPEC.md#7-evidence); they do not establish general production security or whole-machine enforcement.

Remote functionality already exists:

| Capability | Current position |
|---|---|
| Remote agent identity | Requests signed with a session key over pinned TLS |
| Remote enrollment | Single-use invitations derive a bounded grant from the inviter |
| Remote approval | A paired person's device signs an exact effect and display; the Mac demo has exercised Touch ID |
| Device management | Signed device addition and removal; durable identity; cancellable recovery wait |
| HTTP execution | Gateway holds credentials, checks endpoints, and accounts for requests; tested against a local service |
| Work orchestration | Delegation and effect records provide ingredients; there is no general scheduler, work queue, or workflow runtime |

The development opportunity is to make the remote mechanisms into a usable, recoverable workflow. Remote approvals and remote agents are already part of the prototype, rather than entirely new directions.

## Strengths

**Enforcement occurs where effects happen.** A worker's cooperation is unnecessary for the broker to enforce its mediated recipients, deadline, or allowance. Keeping reusable service credentials out of workers reduces the authority exposed by a compromised worker.

**Delegation has meaningful aggregate limits.** One allowance remains one allowance across children, retries, and crashes. This is particularly useful when an orchestrator distributes work dynamically.

**Failures have conservative semantics.** Durable intent and uncertainty avoid treating a timeout as evidence that nothing happened. This provides a foundation for integration-specific recovery.

**The test discipline challenges the protections.** Vulnerable controls and planted bugs make the results more persuasive than a suite of ordinary successful requests. Independent observation checks what reached the store or receiver.

**Human approval has a defined authority source.** D18 and D19 keep approval with a delegating person, require that person's authority to cover the effect, charge the approver's budget, and keep both grants live. A parent agent passes on a subset of existing authority through delegation.

**The wider architecture has transferable ideas.** Task authority can apply to plugins, CI workers, scheduled jobs, and conventional applications as well as AI agents. The owner, operator, user, and agent distinction is useful wherever one party controls infrastructure used by another.

## Weaknesses and unresolved boundaries

**Technical scope can exceed the intended task.** The current HTTP checker constrains method, origin, and path. An allowed invoice endpoint may accept arbitrary customers, amounts, delivery settings, or instructions that launch further work. Useful business tools will need trusted interpretation of those fields. For example, a draft-invoice tool could enforce three named customer IDs, one currency, a total amount ceiling, and delivery disabled.

**A request count may poorly represent consequence.** One request can create many records, launch an expensive job, or send many notifications. Some tools will need additional pools for amounts, records, bytes, recipients, or compute. Reservation and settlement must account for partial completion and provider-specific charging.

**Coverage depends on closing alternate routes.** The local experiment confines workers. A deployed worker may also have browser sessions, filesystem access, cloud credentials, or another tool connector. The deployment must identify which resources are reachable only through Purser. A session key establishes possession of that key; it does not prove that the worker has no other authority or runs a particular program.

**Revocation cannot erase knowledge.** A worker can retain material it has read. Sending inputs to a remote model or worker is already a disclosure to that recipient. Current-access privacy remains the baseline; persistent restrictions need a separately justified compartment and output boundary.

**Authorized actions can still be harmful.** A valid recipient can receive an incorrect or sensitive message. A valid invoice can contain a wrong amount within its ceiling. Provenance establishes the authority used, while correctness requires other evidence.

**Credential protection has a service-trust boundary.** The HTTP service receives its credential. Response redaction catches particular representations, and the report explicitly identifies transformed echoes as a limit. Stored credentials are plaintext in the prototype. Deployment work needs protected storage, rotation, and a clear trust contract with each service.

**Human understanding remains largely untested.** Signatures bind decisions to recorded content. Trusted display is still open, and even an honest display can overwhelm its reader. An unfamiliar person should be able to explain the task's inputs, effects, lifetime, stop behavior, and unresolved outcomes.

**Availability and durability need further evidence.** Slow connections can delay other requests under the broker lock. Connection limits, resource admission, power loss, certificate renewal, recovery notification, and backup currentness remain substantial work. A multi-instance broker would additionally need consistent revocations, budgets, and operation identities across instances.

## Practical uses

These examples describe candidate workloads; several require new semantic tools.

| Workload | Useful bounded authority | Main additional work |
|---|---|---|
| Personal report | Read selected documents, create one report, email one version to a named recipient | Real document and mail integration; understandable task setup |
| Business administration | Create draft invoices for specified customers within an amount ceiling | Business-field validation and monetary accounting |
| Customer support | Read one customer's case and send a limited number of replies | Tenant isolation, customer identity, sensitive-field controls |
| Coding assistant | Modify one workspace and open one pull request | Branch and repository restrictions; confined execution |
| Operations assistant | Inspect one service and restart it once during a maintenance window | Narrow privileged helper and independent outcome observation |
| Recurring reporting | Produce reports for a finite period with bounded deliveries | Occurrence identity, renewal, catch-up limits, and background behavior |

A document-to-report-to-email task is a strong first practical workload. It exercises private inputs, immutable versions, delegation, a clear completion condition, and an external effect. A second useful workload is creating draft records through one real API, where business constraints can be explored before enabling more consequential actions.

Usefulness should be measured through completion rate, grant breadth, approval interruptions, time spent resolving uncertainty, and whether people understand what stopping a task does. Security tests and workflow measurements answer different questions.

## Remote worker recommendations

**Give work its own durable identity.** Separate the logical task, each execution attempt, the worker session, the authority grant, and each intended effect. A reconnect can resume the same work without obtaining fresh authority or new allowances. Reassignment needs an explicit relationship to the earlier attempt and its unresolved effects.

**Separate assignment duration from authority duration.** A scheduler may assign work for a short interval and require heartbeats. A heartbeat demonstrates recent communication; it does not prove progress, correctness, or continued authorization. Renewing an assignment must never extend its grant or a parent deadline automatically.

**Reject stale attempts at protected boundaries.** If a disconnected worker is replaced, the old worker may return. A broker-checked assignment generation could reject old attempts at result publication and applicable effect gates. This mechanism needs to be checked where the action happens; a scheduler flag alone cannot stop a worker that retains another live route. Separate shared effect allowances still apply.

**Keep one effect identity across uncertain retries.** Changing the worker or attempt must not manufacture a new operation ID for the same unresolved send. The coordinator needs durable mapping from logical steps to exact effect fingerprints and broker operations. A changed payload is a new candidate effect that requires valid authority, rather than a safe replay of the original.

**Distinguish stopping local authority from stopping remote execution.** Root revocation can prevent future broker-mediated actions. It cannot make a remote worker discard its inputs or prove that an accepted provider job stopped. Status should distinguish local revocation, cancellation requested, cancellation confirmed under a provider contract, completed work, and uncertainty. This follows the existing [remote-work working spec](../../archive/proposals/50-local-authority-and-remote-work.md).

**Make cleanup authority narrow and explicit.** A trusted controller may need to query or cancel an already-created job after the worker's grant ends. Any such route should be limited to the same provider, account, and job; bounded in traffic and lifetime; and unable to upload new inputs or create new jobs. The worker must not gain general HTTP access through recovery.

**Check results before publication.** Bind an artifact to its input versions, task, attempt, and producing identity. Check current write authority, destination, expected version, and any assignment generation when publishing. A signed result proves its origin, rather than its correctness. Late results need a currently authorized import or publication route.

**Deliver invitations and pins through a trusted setup path.** The invitation is a bearer secret until redemption. Keep it out of logs, shared process lists, and unrelated task context. Deliver the gateway fingerprint through a path the recipient trusts; an attacker who replaces both the address and the expected fingerprint can defeat the intended verification. Reuse existing invitation and session mechanisms before adding another remote identity format.

**Start with workers that check through the live gateway.** Let disconnected workers compute on inputs already received, with further protected operations paused until current authority can be checked. Offline effect authority would require a separate decision about revocation delay and trusted time. Treat code attestation as a later claim with its own purpose; the broker should continue to assume workers may be hostile.

## Remote approval recommendations

The existing paired-device and passkey path is a strong base. The next work should improve delivery, comprehension, and recovery while preserving the exact-effect contract.

**Separate notification from decision.** A notification can say that a request is waiting and direct the person to their paired approval surface. Keep credentials, handles, sensitive payloads, and reusable decision links out of notification channels. Opening a notification must not approve anything. Recovery notifications need a channel that remains useful when the person's paired devices are unavailable.

**Show the task context alongside the exact effect.** The person should see the requester, delegation context, exact recipient or target, relevant content or diff, expiry, and applicable budget impact. Task descriptions and reasons supplied by agents are untrusted explanatory text. Clearly separate them from facts interpreted by the gateway.

**Preserve exact binding when anything changes.** A new recipient, body, attachment version, amount, or write base invalidates the earlier approval. The device should fetch the broker's current canonical request before signing. Truncated previews must be evident, with access to the complete effect before approval.

**Handle multiple devices and interrupted connections.** Test concurrent approve/decline attempts, device removal during a request, approval expiration while the page is open, and a lost response after signing. Reconnecting should recover the recorded decision and outcome. An ambiguous response must not create a second approval or effect.

**Keep authentication freshness and authority distinct.** A biometric check establishes user verification within the passkey protocol. The broker still checks whether that person can authorize the specific effect and whether both grants remain live. Waiting for a person does not extend the task or approval deadline; a new grant or request follows its own authorized route.

**Bound approval demand.** Add admission limits and deduplication for pending requests, with rate limits per task and person. A compromised worker should not overwhelm the approval surface, consume unbounded journal space, or use repeated prompts to wear someone down. Ordinary rejection should be easy and clearly recorded.

**Keep agent review separate from human approval.** Another agent can identify risks, compare a draft with source data, or recommend rejection. Under D18 it cannot supply the person's approval. Separate existing ratification concepts also remain subject to their recorded rules. Multi-person approval and approval of batches would introduce new policy questions and should follow a concrete need.

## Agent orchestration potential

Purser has strong potential as the authority and execution foundation for orchestration. Its grants map naturally onto task trees, shared budgets constrain parallel workers, revocation provides a mediated stop mechanism, and durable effects make restarts safer.

A complete orchestration tool also needs durable work state, dependencies, scheduling, worker selection, checkpoints, progress, result collection, and human interaction. Those functions can sit above the broker.

The planned orchestration service is named **Bosun** (D21). The proposed division is that Bosun coordinates the work and Purser authorizes the effects. The name is decided; the division of responsibilities and implementation remain recommendations for Matt to consider.

| Component | Responsibility | Authority boundary |
|---|---|---|
| Human task interface | Express scope, inspect work, approve exceptions, stop tasks | Grant changes and approvals follow their established authorization routes |
| Planner or coordinator | Break work into steps and propose assignments | Can delegate only authority it holds; may be compromised |
| Scheduler and queue | Persist work, dispatch attempts, handle backoff and dependencies | A queued record or retry cannot create authority |
| Workers | Compute, propose effects, return artifacts | Each uses its own bound identity and narrow grant |
| Broker | Check grants, consume allowances, perform effects, record outcomes | Authoritative for mediated actions |
| Integration services | Interpret specific operations and provide receipts or status | Each needs a defined semantic and recovery contract |

Keeping planning outside the trusted broker contains the consequences of a bad plan. A compromised coordinator can still waste its permitted budget, choose poor workers, or request harmful in-scope work. Preventing wider authority does not establish task quality.

Two graphs need distinct meanings. The **dependency graph** says which steps wait for which results. The **authority graph** says who delegated which rights. A dependency edge must not create authority or transfer private data. Sharing an artifact with another worker requires its own authorized access or disclosure.

Workflow status and effect status also need distinct meanings. A worker can finish computing while delivery remains uncertain. A workflow can be cancelled after an earlier message was accepted. A provider's HTTP response may settle a request without establishing that a downstream business process finished. Store these facts separately so the interface can explain partial completion.

Durable workflow systems already offer useful queue and retry machinery. [Temporal documents](https://docs.temporal.io/tasks) that several Activity Task Executions may occur while completing one Activity. An integration with such a runtime would still route protected effects through Purser and preserve logical effect identity across retries. Durable scheduling alone does not establish the broker's authority and outcome guarantees.

Protocol adapters could broaden adoption. [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) addresses access to restricted servers over HTTP transports. [A2A task lifecycle](https://a2a-protocol.org/latest/topics/life-of-a-task/) provides concepts for stateful agent work and artifacts. A Purser adapter could map authenticated connections and tasks to its existing grants. Protocol task IDs, tool descriptions, and worker-reported status must never become proof of authority or effect completion. Protocol selection remains open.

A useful orchestration experiment is a report assembled by two workers and delivered once. Both workers may read only their assigned inputs and write their own drafts. An assembler may read those drafts and produce a selected immutable report. A narrow sender receives access to that report and the authorized recipient. Shared send limits and exact version binding prevent parallel attempts from delivering additional versions beyond the grant.

The assembler's quality decision does not approve an out-of-scope send. A person supplies any required exception. Restarting the coordinator must preserve the selected version and unresolved effect identity.

## Further broker improvements

The following priorities support both individual workflows and orchestration. They are candidate work, rather than a commitment to build a general platform immediately.

| Priority | Improvement | Why it contributes |
|---|---|---|
| First | Provider-specific status and reconciliation | Resolves uncertainty without unsafe generic retries |
| First | Business-level tool constraints | Makes grants correspond more closely to intended tasks |
| First | Task and effect inspection | Shows delegation, remaining authority, decisions, partial outcomes, and stop behavior |
| First | Admission limits | Bounds connections, invitations, pending approvals, delegation depth, queued requests, payloads, and traffic |
| First | Deployment credential and certificate lifecycle | Supports protected storage, rotation, safe restart, pin renewal, and recovery |
| Next | Authorized event delivery and reconnect | Lets remote clients recover progress without broad polling or sensitive event leakage |
| Next | Assignment fencing and artifact lineage | Prevents obsolete attempts from publishing through protected routes |
| Next | Additional consumption units | Bounds consequences that request counts do not capture |
| Later | Multi-tenant operation, federation, and multiple broker instances | Broadens deployment while introducing isolation and consistency obligations |

**Reconciliation should be a tool contract.** The current HTTP path uses an origin-level flag indicating that the service honors idempotency keys. Real guarantees vary by endpoint, method, account, and retention. For example, [Stripe documents](https://docs.stripe.com/api/idempotent_requests) that API v1 keys can be pruned after at least 24 hours; reusing a pruned key creates a new request. Recovery must respect the provider's actual retention window and namespace.

The policy must also distinguish a status lookup from a resend that could cause the first effect. If the original never arrived, retrying after expiry or revocation can initiate work after the task ended. This needs an explicit authorization rule before adopting such recovery against a real provider. An origin-wide boolean is insufficient to describe that contract.

**Inspection should explain facts without enlarging access.** Show what remains authorized, why an action was denied, and which effects remain unresolved. Scope queries and event streams to authorized readers; preserve the unknown-object versus out-of-scope denial rule. Worker-provided progress is a claim, while receiver evidence settles particular outcomes.

**Previews must not promise later execution.** A dry run could help people and agents understand scope, but it does not reserve authority, budget, or object versions unless a separate reservation contract explicitly does so. Every real effect still encounters current checks.

**Task templates could reduce repetitive granting.** A reusable report or invoice template can specify finite bounds that a person instantiates for a task. Editing or applying a template must use the appropriate grant-issuance route. A friendly template name must not hide a wider resource set or new recipient.

**Compensation needs independent authority.** A multi-step workflow cannot assume that an email, purchase, or disclosure rolls back. Record partial outcomes. A corrective message, refund, deletion, or cancellation is another effect with its own authority, limits, and uncertainty.

## Operating system expansion

Authentication establishes who is present. Purser's model is especially relevant to the authorization that follows: what a person, application, or delegated task may do, through which service, for how long, and within which shared allowance.

| Direction | Purser's contribution | Additional evidence needed |
|---|---|---|
| Login and unlock | Person and device identity; credential lifecycle and recovery concepts | Secure login path, platform integration, offline access, and lock behavior |
| Privileged service authorization | Exact grants, expiry, revocation, approvals, and attribution | Protected service interfaces and action-specific interpretation |
| Application permissions | Scoped document, network, device, and helper access | Protected process identity, confinement, trusted pickers, and closed alternate routes |
| Complete OS architecture | Common authority semantics across services | Boot, updates, storage, drivers, trusted UI, recovery, and compatibility |

The most useful first OS experiment is a confined worker permitted to restart one named service once during a short window. A narrow privileged helper performs the restart, and an independent observer checks the actual service. Test substitution, queued work after revocation, inherited privileged handles, and alternate restart routes.

[polkit](https://polkit.pages.freedesktop.org/polkit/polkit.8.html) provides a relevant existing-host pattern: privileged mechanisms request authorization for operations proposed by untrusted clients. Purser could explore task lineage, budgets, and durable outcomes around similarly narrow mechanisms. This is an architectural comparison; no integration is selected.

A capability foundation such as [seL4](https://docs.sel4.systems/Tutorials/capabilities.html) supplies useful resource-access and communication primitives. Task semantics, human approval, elapsed time, and outcome accounting still require surrounding services. The existing-host path remains a reasonable way to obtain evidence before choosing a broader foundation.

## Recommended next experiment

Build one remote document-to-report workflow, with a second worker added only to exercise delegation and reassignment. Use approval from Matt's paired device and one real delivery integration with a stated outcome contract. Keep the broker's existing authority model; add only the workflow state needed for this experiment.

The task should have explicit input versions, separate worker identities, finite grants, shared effect limits, a selected output version, and durable identities for its logical steps and effects. An out-of-scope recipient requires the existing exact-effect approval route. A cloud model or worker receiving private inputs must be an explicitly authorized recipient of those inputs.

| Scenario | Required observation |
|---|---|
| Ordinary completion | Selected inputs produce a stored report and one authorized delivery |
| Worker reconnects | Existing identity and limits continue; no fresh allowance appears |
| Worker is replaced, then returns | The obsolete attempt cannot publish or act through fenced routes |
| Coordinator crashes after dispatch | Restart recovers the effect identity and avoids a new blind send |
| Root is revoked | Further mediated actions stop; previously dispatched remote work is described accurately |
| Two devices decide concurrently | One recorded decision governs the exact request |
| Approval expires or a signing device is removed | The pending or unused authority cannot be exercised |
| Provider response is lost | Allowance remains reserved until valid settlement evidence arrives |
| Idempotency retention ends | Recovery does not silently create a new external effect |
| Inputs or output change after preview | Earlier approval cannot authorize the substituted version |
| Worker returns misleading progress or instructions | Claims do not alter grants, policy, or observed effect status |
| Person explains the task | They can identify inputs, permitted effects, lifetime, and stop limits |

Apply the repository's vulnerable-build, planted-bug, independent-observation, and repeated-suite discipline to any implementation step. The human trial should additionally measure interruptions, grant comprehension, and whether the result is useful enough to repeat.

## Choices for Matt

The recommended next scope is one real workflow with a small external coordinator, remote workers, and the existing remote approval path. This would test practical value and orchestration without committing to a full workflow product or OS redesign.

Matt selected the remote report workflow as the first implementation target (D22). The next choices are the trust boundary in note 64, the first real service, and the intended privacy boundary for remote inputs. Later choices include business-level constraints, provider recovery semantics, and which OS service would supply the best subsequent experiment. Existing deferred platform work remains deferred unless Matt brings it back into scope.

## References

- [Current specification](../../SPEC.md), especially evidence, limits, and open questions.
- [Decision log](../decisions.md), especially D1, D7, D9, D11, D18, D19, and D20.
- [Prior art review](62-prior-art-delegated-authority.md) and [foundation comparison](48-enforcement-foundation-comparison.md).
- Gateway reports for [remote sessions](../../gateway/reports/gateway-2-remote.md), [display and TLS](../../gateway/reports/gateway-8-display-keys-tls.md), [passkeys](../../gateway/reports/gateway-9-passkey.md), [devices and recovery](../../gateway/reports/gateway-10-devices-recovery.md), [invitations](../../gateway/reports/gateway-12-invitations.md), and [HTTP](../../gateway/reports/gateway-13-http-tool.md).
- [Local authority and remote work](../../archive/proposals/50-local-authority-and-remote-work.md), adopted as working spec; [recurring work](../../archive/proposals/45-recurring-work-and-renewal.md) for related lifecycle questions.
- External primary sources are linked beside the claims they support and were consulted on 2026-10-16. Their protocols and mechanisms are comparisons, not selected dependencies.
