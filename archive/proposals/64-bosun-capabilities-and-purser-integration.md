# 64. Bosun capabilities and Purser integration

> **Filed in the archive 2026-10-21:** Historical Bosun foundation; core workload implemented. D21/D22 chose the name and report workload. The proposed Purser workflow validator, signed commissioning manifest, gateway mailbox and cross-funding effect slots were not thereby accepted or implemented. Current integration requests stay in STATUS.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

**Proposed plan, 2026-10-16. Requested by Matt.** Bosun's name is decided (D21). Its first implementation target is a remote report workflow: split inputs, assemble a report, approve it, and deliver it (D22). Architecture, interfaces, and defaults below are recommendations for Matt's decision. No Bosun implementation or new Purser interface exists yet.

Bosun coordinates delegated work. Purser enforces authority and performs protected effects. The recommended design is a durable Python coordinator using Purser through its wire protocol, with remote workers supported from the first useful workflow. A small set of broker-enforced workflow constraints would preserve the security stance when a worker or the coordinator misbehaves.

Robustness means recovering without inventing authority, initiating duplicate effects through mediated routes, concealing partial completion, or treating remote silence as proof that work stopped. It also means bounded resource use and an interface a person can understand. Additional adapters and distributed deployment should follow demonstrated contracts rather than enlarge the initial implementation all at once.

## First workflow and capability scope

The first workflow has two analysts, one assembler, and one delivery role. Analysts may run on another machine. Each receives selected input versions and writes a separate draft. The assembler reads the chosen draft versions and produces a candidate report. A person approves the exact report and delivery through the existing paired-device path. Purser performs the send and records its outcome.

The initial report graph is fixed and reviewed. A later planner can propose a graph, but its descriptions and generated instructions cannot grant authority. This provides a useful baseline before dynamic decomposition adds more state and attack surface.

| Capability | Initial scope | Later expansion |
|---|---|---|
| Work definitions | Versioned report template with explicit inputs, outputs, dependencies, and effect slots | Other templates and bounded proposed graphs |
| Scheduling | Ready steps, bounded parallelism, backoff, attempt deadlines | Priorities and resource-aware placement |
| Workers | Local and invited remote workers with separate identities | Managed worker pools and external agent adapters |
| Delegation | Fixed role ceilings under live source authority | Bounded nested delegation where a workload requires it |
| Results | Drafts, versioned artifacts, explicit selection and publication | Typed datasets, patches, and larger artifact transfers |
| Human interaction | Task inspection, exact release approval, stop, and uncertainty resolution | Additional narrow human actions |
| Recovery | Durable commands, receipts, reassignment, and effect reconciliation | Additional provider-specific recovery |
| Recurrence | One run | Finite recurring authority under D6 and note 45 |
| Deployment | One active Bosun controller and one authoritative Purser | Replication only after leader and shared-state semantics are proved |

Cloud provisioning, general browser automation, arbitrary host commands, and cross-organization federation are outside the first workflow. External computation receiving private inputs must be an explicitly permitted disclosure.

## Architecture and trust responsibilities

```mermaid
flowchart TB
    H[Person and paired approval device] -->|Authorize bounded workflow and exact release| P[Purser authority and effect gate]
    H -->|Inspect and request work| B[Bosun coordinator]
    B -->|Propose assignments and query receipts| P
    B --> L[Bosun workflow ledger]
    W[Local and remote workers] -->|Signed requests over protected transport| P
    P -->|Scoped assignment metadata and object views| W
    P --> S[Protected object store and authority ledger]
    P -->|Build checked effect and record outcome| T[Mail or semantic service integration]
```

The proposed worker assignment channel passes through Purser initially. Bosun decides which eligible step it wants assigned; Purser validates and records the assignment under a previously authorized contract. Purser is not responsible for optimizing schedules or reasoning about the report's quality.

| Component | Trusted responsibility | Failure or compromise boundary |
|---|---|---|
| Person's paired device | Present canonical decisions and sign them with the person's credential | Trusted display remains an assumption; device compromise can mislead the person |
| Purser and narrow workflow validator | Authenticate peers, enforce grants and workflow constraints, perform effects, preserve authoritative records | Compromise defeats mediated guarantees within the established trusted-base assumption |
| Bosun coordinator | Choose ready work, persist scheduling state, explain progress | Can waste granted resources or choose poor work; cannot bypass broker-enforced constraints |
| Planner and workers | Produce proposed plans, artifacts, and progress claims | Their statements are untrusted data |
| External service | Execute the particular operation and supply evidence under its contract | Local revocation cannot prove deletion or termination of already-dispatched remote work |

Calling Bosun untrusted is meaningful only for properties enforced elsewhere. A coordinator holding a broad ordinary parent grant can misuse any authority that grant actually provides. Keeping a field called `selected_report` in Bosun's database cannot prevent that coordinator from sending a different in-scope report.

For stronger promises, the recommendation is a **bounded workflow contract stored and checked by Purser**. It specifies role ceilings, permitted input views and output slots, attempt limits, dependencies relevant to release, and external effect cardinality. Bosun requests execution within that contract. It does not receive unrestricted root issuance or the operator's control channel.

The validator should check a small explicit contract, not execute a general policy language or trust an LLM's interpretation. This increases trusted broker functionality, so its scope is a decision for Matt before implementation. A lighter prototype using existing grants can test scheduling, but must make narrower claims about a compromised coordinator.

Coordination needs an explicit bounded permission vocabulary. A generic `derive` grant must not implicitly authorize commissioning or access to every workflow. Purser creates role grants as derivatives of the manifest's actual live source grants; Bosun requests evaluation of the previously authorized rules. No request label replaces real grant ancestry, and no person is impersonated. Every individual operation must fit its actual authority basis; unrelated grants cannot be flattened into a wider grant.

## Authority commissioning and workflow contracts

Commissioning is the act of establishing the run's bounded authority. The proposed deployment route is a person's signed action over a canonical manifest, backed by that person's live source grants and applicable owner policy. It is distinct from approval of one effect under D18 and D19. Bosun cannot turn an effect approval into standing authority or use it to add an operation.

The first lab setup may pre-create source and output objects and issue source grants through the harness, as Purser does today. That remains a fixture. A deployable workflow needs an authenticated commissioning route before Bosun is allowed to create runs for ordinary users. The existing operator control channel is not a public workflow API.

The manifest should bind:

- A schema version, run identity, template revision, canonical digest, owner or delegating person, and source authority references.
- Input object IDs, exact versions, content digests, and the identities or approved worker classes allowed to receive them.
- A bounded dependency graph, role-specific operation and resource ceilings, and allowed changes to worker assignment.
- Separate output slots for each bounded attempt, permitted final destination, and rules for selecting and sealing the final artifact.
- External effect slots, allowed tools and targets, approval requirements, applicable pools, and traffic limits.
- A finite run deadline, maximum attempt duration and count, concurrency, payload limits, and any narrow cleanup route.
- Visibility and retention rules for workflow metadata, artifacts, evidence, and authorized readers.

Submission is idempotent: the same commissioning ID and exact manifest return the existing run; changed content is refused. Source authority must cover every authorized consequence. Editing a manifest cannot widen an active run. The first version should stop and commission a new revision through the proper route when material scope changes are needed.

This contract is a proposal, not a decision to revive every deferred graph, storage, or platform mechanism. It uses fixed finite task graphs and existing authority invariants.

## Identity and state ownership

| Identity or record | Meaning | Authoritative location |
|---|---|---|
| Run ID and manifest digest | One commissioned workflow and its immutable bounds | Purser; referenced by Bosun |
| Step ID | One logical unit of work within that run | Manifest and Bosun scheduling ledger |
| Attempt ID and generation | One assignment of that step to a worker | Purser for admission and invalidation; mirrored by Bosun |
| Worker peer and session key | Authenticated caller identity | Purser enrollment and session records |
| Grant ID | Actual authority, live dependencies, and applicable pools | Purser |
| Command ID | One coordinator request and its exact fingerprint | Durable outbox in Bosun; receipt in Purser |
| Artifact reference | Object, version, digest, producer, and lineage | Purser store and attribution; references in Bosun |
| Effect slot ID | One allowed logical external commitment | Purser |
| Effect attempt and operation ID | One physical dispatch attempt and replay result | Purser |
| Approval ID | One person's decision on one exact request | Purser |
| Provider job or receipt ID | External evidence whose meaning depends on its integration | Purser reconciliation records |
| Event cursor | Position in an authorized change feed | Purser or Bosun for its own events; never authority |

Bosun's ledger stores scheduling facts and views of broker facts. It does not edit Purser's SQLite database, import broker implementation code, calculate authoritative refunds, or maintain a competing grant ledger.

Use separate SQLite databases initially, with no assumption of a distributed transaction. Bosun persists an outbound command before sending it. Purser persists its accepted operation and receipt. A lost reply is resolved by replay or an authorized lookup of the same command, not by creating a replacement ID.

Every mutating command needs the same ID plus different content to be rejected. Receipts need protected retention long enough for the run's recovery contract; after a receipt is unavailable, a client must not infer that the command never ran. A Bosun restore that is older than Purser must reconcile forward from Purser. A stale restore of Purser cannot be repaired from Bosun's claims of what remained authorized.

## Workflow and attempt lifecycle

Model authorization, scheduling, and external outcomes separately. A single `completed` field cannot express a report computed successfully while its send remains uncertain.

| Lifecycle | Suggested states | Meaning |
|---|---|---|
| Run authority | Pending, active, revoked, expired, clock uncertain | Whether protected work can proceed |
| Step | Blocked, ready, assigned, running, result available, selected, failed, cancelled | Scheduling progress; evidence accompanies relevant transitions |
| Attempt | Offered, claimed, running, result submitted, superseded, ended | One worker's assignment; heartbeat is only a liveness claim |
| Release | Unbound, sealed, waiting approval, approved, declined, dispatching, settled, uncertain | State of one external effect slot |
| Remote job | Requested, accepted, cancellation requested, confirmed stopped, completed, unresolved | Integration-specific remote state |

A parent dependency completing does not confer authority on its successor. Purser checks the successor's own role ceiling and data access. A worker's `done` message does not establish that a particular version exists, was produced by its attempt, or is eligible for selection.

Assignment timing is separate from authority timing. Heartbeats can keep a permitted assignment live within its ceiling, but cannot extend the grant, run deadline, or upstream authority. Losing contact prompts a bounded recovery action. It is not evidence that the old worker stopped.

The proposed replacement operation validates the expected generation, invalidates the old attempt, revokes its associated grants, and records the new generation in Purser's transaction. New grants and invitations are tied to that generation. If a clean atomic replacement is too large for the first step, confirm broker revocation before admitting a replacement, accepting the availability gap. Bosun must pause reassignment when the broker cannot confirm the boundary.

An effect handed off before replacement may still finish. An old draft published before revocation may remain as attributed data. Neither event entitles the old attempt to submit a new result or perform later work. Current-generation checks must apply to every reachable protected operation, including generic object or send operations; a guarded wrapper with an unguarded underlying route is insufficient.

## Object access and report publication

The first workflow needs three distinctions the current general object interface does not fully express.

**Read and write scopes are separate.** A grant's operations currently apply to its whole object set. Giving a worker both `read` and `write` over the union of its inputs and outputs lets it write inputs. Issue separate narrow read and write grants, or enforce equivalent per-operation bindings in the new contract. Never flatten role grants into a broader union for client convenience.

**Input versions must be enforced.** `obj.read` currently accepts a caller-chosen version or returns the latest. Merely putting a version in Bosun's assignment does not restrict the worker. Add an immutable version view or equivalent grant restriction enforced by Purser, including when the caller omits a version. Derivation must preserve that restriction. A caller must not recover broader access through another handle issued for the same run.

**Result submission and final publication are different.** Each attempt writes a bounded staging object. Submission references an exact stored version and digest; Purser verifies its attribution, assignment, slot, and current authority. Final selection seals an immutable version. Workers receive no ordinary write route to the final published report or broker selection record.

`obj.write` currently uses expected-version concurrency, without a durable cross-connection operation ID. After a lost response, a conflict alone does not prove which writer published. The new result operation needs an idempotent receipt bound to the exact artifact and existing write intent/attribution recovery. It must reuse the established store and journal publication discipline rather than assume the filesystem and SQLite commit atomically.

For the first experiment, preallocate a bounded set of staging objects and candidate output slots. General object creation through `store.create` remains a harness operation. A later workspace-allocation tool would need quotas, permitted object types, attribution, and cleanup semantics.

Treat prompts, model output, fetched pages, filenames, and worker progress as untrusted content. No artifact can change its own reader set, authority, selected status, retention rule, or destination. Hashes establish byte identity; signatures establish origin. Neither establishes the report's correctness.

## Exact release and effect accounting

The proposed first report workflow requires a person's approval of its final delivery. This is a workflow-specific restriction; Purser's general policy continues to permit in-scope effects without routine prompts.

The sender holds the required operation, a version-limited view of the sealed report, and workflow-bound release authority. It has no general outbound endpoint or arbitrary recipient route. The canonical release binds the run, slot, report version and digest, recipients including Cc and Bcc, subject, body, attachments, and relevant funding information.

The slot and canonical workflow context must be part of the broker's interpreted effect and approved display. Preserve D18 and D19: only an eligible delegating person approves, that person's authority covers the effect, their budget pays, the request lasts at most the current five-minute window, and both source grants remain live through execution. Adding workflow context to signatures requires explicit version and compatibility review.

An approval changes neither the slot cardinality nor the task's lifetime. In particular, the existing approved-send path uses the approver's lineage and budget. A task's own send pool alone cannot enforce one delivery across several separately funded approvals. Check the workflow slot on both ordinary and approved sends, and consume its commitment with the durable intent in the same broker transaction.

Distinguish a stable logical slot from physical attempts. Replaying the same physical operation returns its first result. A confirmed pre-effect failure may permit a new physical attempt, with a new operation ID, under the same slot and a finite retry limit. Only Purser can admit that transition based on adequate evidence. An uncertain attempt cannot be replaced by a fresh operation ID, grant, worker, approval, or renamed workflow step.

Once an attempt is accepted, no further delivery under that slot is allowed. Business failure and transport acceptance remain separate facts: the HTTP tool currently counts any response as `accepted`, including errors. The interface must not translate that automatically into successful business completion. A provider's asynchronous job needs a defined completion contract.

Prefer status queries for uncertain operations. Resending requires endpoint-specific evidence about idempotency scope, retention, payload equality, credentials, and whether another execution is possible. [Stripe's API documentation](https://docs.stripe.com/api/idempotent_requests) provides a concrete caution: an API v1 key can be pruned after at least 24 hours, and reuse after pruning creates a new request. Purser's current origin-level `idempotent` flag is too coarse for this workflow guarantee.

Recording late evidence about an earlier attempt is accounting. Sending again when the original might never have arrived is a possible new effect and needs a current, explicit authorization basis. Revocation cannot be bypassed by calling a resend reconciliation. If no safe route exists, retain uncertainty and its reservation.

A decline ends this release path. The coordinator must not silently reword the request and ask again indefinitely. Expiry or a changed artifact requires a new exact request under a bounded, visible resume policy. Corrective mail, cancellation, or another compensating action is a separate effect requiring its own authority.

## Remote agents and communication

Yes: Bosun can orchestrate workers on other machines. Purser already has invitations, signed remote requests, pinned TLS, peer-bound handles, and durable sessions. Bosun adds work assignment, dependencies, result selection, and recovery around those mechanisms.

The recommended initial remote flow is:

1. A person commissions a bounded run and approves which remote identities or execution environments may receive its inputs.
2. Bosun proposes a role assignment using a stable command ID. Purser validates its role, current generation, limits, source grants, and recipient eligibility.
3. Purser creates a constrained invitation using the existing enrollment mechanism. The worker generates its own session key, verifies the gateway fingerprint through a trusted setup path, and redeems the code.
4. The worker polls a scoped assignment operation over Purser's existing signed remote channel. Replies contain bounded task metadata and authorized object references. Inputs and instructions are fetched through protected views.
5. The worker computes and submits a bounded result reference. Purser records admission evidence; Bosun decides whether to schedule eligible successors.
6. On disconnect, the worker reconnects as the same identity and obtains the authoritative assignment and receipt state. Reassignment follows the invalidation contract above.

The gateway assignment mailbox is a proposed interface. It stores only the small authoritative binding and metadata needed to mediate disclosure; Bosun owns scheduling policy and its dependency queue. Long polling, if added, must release broker locks while waiting. Bounded polling is sufficient initially.

All mailbox operations need authenticated identity, run and role scope, strict schemas, quotas, replay protection, and current authority checks. They cannot carry arbitrary shell commands or agent-chosen credentials. The worker's claimed run ID or capability advertisement is never identity evidence. Broad worker skill descriptions are placement hints, not grant sources.

A remote worker can compute on inputs it already has while disconnected. Further protected reads, publications, and effects require the live gateway. There is no initial offline effect token or immediate remote-termination promise. Local revocation closes mediated routes; remote deletion, compute termination, and provider billing need separate evidence.

TLS protects transport; it does not confine a remote host. A worker with unrelated browser sessions or credentials can act outside Purser's coverage. The first real deployment should use a controlled host or VM with explicit permitted routes. Sandbox configuration and code attestation are separate claims; naming a process trusted does not establish either.

Distinguish the worker's session signing key from model or API credentials. Worker keys stay on that worker. Reusable service credentials stay with Purser or an explicitly trusted integration. A gateway-managed model call can meter requests and protect a provider key; a third-party autonomous agent with its own account remains an external service with its own retention and spending contract.

## Remote approvals and user controls

Reuse the paired-device and passkey route. Bosun links a workflow to the relevant approval ID; the person's device fetches Purser's canonical display and signs directly. Bosun never receives the person's private key or signs approval on their behalf. A general OAuth login or a message from another agent is not an approval.

Keep notifications separate from decisions. A notification points to the paired surface and carries minimal metadata. It does not contain a reusable approval link, grant handle, credential, or sensitive report. Opening it cannot authorize a send. Delivery of a notification is not proof that the person saw it. Recovery notices need a channel useful when paired devices are offline, without giving that channel power to approve.

The run view should explain selected inputs, worker identities and locations, stage progress, remaining limits, the sealed report, approvals, external outcomes, and unresolved work. Label worker-reported progress and provider-confirmed results accordingly. Denials and inspection must preserve Purser's non-disclosure rules.

The person's continued inspection of their records needs an independently authorized read route, so ending worker authority does not remove the person's ability to understand an outcome. This does not grant workers access to other tasks' history. Render reports and previews as untrusted content: no active scripts, automatic external fetches, or hidden requests from embedded markup. Stop preserves already-produced user data; cleanup follows authorized retention rules rather than deleting drafts merely because their producer was revoked.

Define controls precisely:

| Control | Intended effect |
|---|---|
| Pause scheduling | Stops Bosun assigning new work; current grants remain live unless separately revoked |
| Stop run | Requests broker revocation of run-dependent authority; stops subsequent mediated actions |
| Cancel attempt | Invalidates that assignment and its grants; other eligible work may continue |
| Request remote cancellation | Uses a narrow preauthorized provider/job control route; status remains pending until adequate evidence arrives |
| Resume | Rechecks existing valid state; never reactivates revoked or expired grants |

The person needs a direct Purser stop route even if Bosun is unavailable or malicious. A stop button cannot report confirmed revocation until Purser records it. Loss of connection should display that confirmation is unavailable, while keeping the stop request durably pending. Revocation and settlement records retain protected storage capacity when new work is refused.

## Purser integration and interface gaps

All new names in the following table are illustrative semantic operations, not existing wire methods or an approved schema. Final changes belong in `gateway/protocol.md` only when implemented and verified.

| Need | Existing base | Proposed addition or restriction |
|---|---|---|
| Run commissioning | Person signatures, grants, narrowing | Signed bounded manifest under live source authority; idempotent issuance receipt |
| Role and attempt binding | Derive, invite, revoke | Constrained assignment and replacement; generation checked by every reachable route |
| Work delivery | Signed sessions and invitation enrollment | Scoped assignment mailbox and acknowledgments |
| Exact input versions | Object/version reads | Broker-enforced immutable version views |
| Result admission | Expected-version writes and attribution | Durable result receipt; current attempt and output slot checks |
| Final release | Exact mail, approvals, shared pools, commit path | Sealed artifact binding and one logical effect slot across all funding paths |
| Recoverable commands | Send operation IDs and durable state | Idempotency for assignment, invitation issuance, result submission, and sealing |
| Scoped inspection | Handle description and status lookup | Authorized run/attempt/effect receipt queries with uniform denials |
| Progress delivery | Request/response protocol | Bounded authorized polling first; resumable event feed later |
| Stop independent of Bosun | Ancestor revocation | Person-accessible run revocation using verified run/source binding |
| Real provider settlement | Receiver query; HTTP reconciliation | Per-tool status, idempotency horizon, and cancellation contracts |

An illustrative command family would cover authorize, assign, inspect assignment, replace attempt, submit result, seal report, prepare release, dispatch, inspect receipt, and stop. Do not add a generic `act_as`, arbitrary command executor, root-grant issuer, or proxy to the operator channel.

Source inspection identifies concrete gaps rather than completed vulnerabilities: [the grant representation](../../gateway/purser/broker.py) has object sets without read-version limits; reads can choose a version; writes lack a cross-connection operation ID; and `status.get` currently reaches a journal lookup without caller or handle authorization in that path. Do not expose a richer remote status feed by reusing that lookup as though it already enforces workflow visibility. Test cross-run and cross-person inspection before deployment.

Existing schemas must remain strict. Additive changes must preserve old semantics and narrowing; incompatible envelope, grant, or signature meanings need explicit protocol version handling. Old clients must not turn an omitted workflow binding into unrestricted access.

## Additional interfaces that increase useful functionality

The best extensions give Bosun more useful operations while keeping Purser responsible for interpreting and executing the protected effect. A protocol wrapper supplies connectivity; it does not make a tool's semantics safe.

| Interface | Useful function for Bosun | Required security contract | Suggested order |
|---|---|---|---|
| Immutable artifact and snapshot interface | Share exact inputs and reports across local and remote stages | Version/digest binding, reader scope, quotas, mediated transfers; no unrestricted paths or bearer download links | First workflow |
| Work assignment and receipt interface | Enroll workers, deliver eligible assignments, recover after disconnect | Authenticated peers, role ceilings, idempotent commands, generation checks, bounded inboxes | First workflow |
| Workflow status and event interface | Responsive run view and remote progress | Authorized per-run readers, current access at delivery, bounded replay and cursors, evidence labels | Polling first, streaming next |
| Semantic mail and business tools | Deliver reports or create constrained records | Gateway-built requests; exact recipients, versions and business fields; provider-specific outcomes | First real integration, then expand |
| MCP server front end | Let compatible agent clients discover and call Purser tools | Map each authenticated client/task to its own grants; strict tool arguments; no broad shared proxy identity | After core report flow |
| A2A adapter | Work with external task-based agent services | Bind provider tasks to local run/attempt IDs; authorize disclosures and dispatch; distrust reported completion until verified | After controlled remote worker |
| Bounded compute interface | Run parsing, calculations, document conversion, or model calls | Fixed recipes or reviewed runtimes; CPU/memory/time/output limits; explicit input disclosure and network scope | After artifact contract |
| Repository patch interface | Assign code changes and collect reviewable results | Exact base revision, bounded repository/path scope, patch-only publication, hooks and execution separately confined | Later workload |
| Typed query interface | Read business data for a report | Fixed query shapes, tenant and field limits, row/byte bounds; backend permissions independently restricted | When a real data source requires it |
| Trigger and webhook intake | Start eligible work from an external event | Verify source, deduplicate, bind event to finite preauthorized rule; payload never creates a grant or a fresh budget | After one-run reliability |

[MCP tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) expose named operations with schemas, while [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) supplies an HTTP authorization framework. A Purser front end should advertise only appropriate operations and still enforce its own grants at every call. Tool annotations and descriptions are not enforcement. Interactive client confirmation is not the person's signed exact-effect approval.

Prefer an MCP server exposing Purser's checked operations before a generic MCP client able to call arbitrary third-party servers. A third-party server executing effects becomes a semantic integration with its own trust, replay, and reconciliation obligations. Allowlisting its name or schema is insufficient.

[A2A](https://a2a-protocol.org/latest/topics/life-of-a-task/) provides useful task and artifact lifecycle concepts. An adapter can map those concepts to Bosun while keeping the provider's state separate from Purser's local authority. External task metadata cannot determine local grant ancestry. A remote cancellation acknowledgment has only the meaning the provider actually implements.

OAuth-based services may supply narrower upstream credentials. [Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396.html) can express detailed permission requests, and [Token Exchange](https://www.rfc-editor.org/rfc/rfc8693.html) defines delegation and impersonation token exchanges. These are possible integration mechanisms. Keep credentials in the gateway, enforce audience and scope, and preserve local budgets and revocation. Obtaining a token or exchanging one does not itself prove the provider enforced the intended task contract.

For larger artifacts, prefer bounded chunk operations that recheck current authority and charge transfer limits. A long-lived presigned URL or raw file descriptor could outlive the gate and weaken immediate revocation. A typed query tool should avoid arbitrary SQL with functions or procedures that can cause effects. A compute tool should return staged artifacts rather than directly mutate host files. A repository tool should not execute agent-supplied shell text or repository hooks as an incidental part of accepting a patch.

Remote inputs and tool responses can contain prompt injection. No connector should interpret them as policy changes, extra recipients, new endpoints, or an instruction to obtain broader credentials. Returning data to the requesting worker is itself a scoped disclosure.

## Persistence and recovery sequences

**Assignment reply lost.** Bosun's persisted command ID is replayed. Purser returns the existing assignment and invitation state. It does not mint another child, invitation, or allocation. Invitation recovery must preserve secrecy: because existing invitation codes are stored only as hashes, returning the original code after loss needs a new explicit mechanism or a safe cancellation-and-reissue operation bound to the same assignment. Never recreate a code by weakening storage rules.

**Worker result reply lost.** The worker queries the same submission ID. Purser returns the actual attributed version and admission result. A different payload under that ID is refused. A plain expected-version conflict is insufficient evidence of success.

**Bosun crashes after an effect is handed off.** Startup reconciles its outbox and broker receipts before scheduling affected work. An existing intent or uncertain effect blocks replacement dispatch. The provider contract determines safe settlement. No workflow replay creates a new operation ID to escape uncertainty.

**Purser restarts or time becomes uncertain.** Bosun pauses authority-dependent transitions until the broker establishes admissibility. Its own wall clock cannot authorize a new attempt or shorten a recovery wait. Heartbeats and scheduling timers do not establish grant liveness.

**Old worker returns after replacement.** Broker generation and grant checks reject new protected operations and result admission. Work already handed off remains recorded under the old attempt. Its results are not silently relabeled as the replacement's work.

**Remote job outlives the run.** A narrowly bounded cleanup controller may poll or cancel that existing job if its own authority remains valid. It cannot start a replacement job, upload fresh inputs, or grant the expired worker new access. Importing a late report needs a currently authorized route; recording an outcome does not require exposing its payload to an expired worker.

**Bosun's ledger is corrupted or lost.** Stop new scheduling, preserve Purser authority and effect state, and rebuild only facts supported by authoritative receipts. A missing Bosun row is not evidence of an unused slot. Unknown integrity or database generation is a stop condition for new effects.

## Resource limits and deployment profile

Use explicit finite limits from the first milestone. Suggested laboratory values below are proposals, chosen to keep tests and the first trial small; they are not runtime defaults yet.

| Limit | Suggested first experiment |
|---|---|
| Concurrent runs and controllers | One run, one active controller |
| Graph | Two analysis steps, one assembly step, one delivery slot; no cycles |
| Parallel analysis | At most two active analysts |
| Attempts | At most three per compute step, with distinct preallocated staging slots |
| Lifetime | One-hour run ceiling; each compute grant at most ten minutes and never beyond ancestors |
| Liveness | Heartbeat about every fifteen seconds; investigate silence after sixty seconds, then confirm broker invalidation before replacement |
| Inputs and outputs | At most two 256 KiB input snapshots; 64 KiB per draft/report; preserve the existing 1 MiB wire-frame ceiling |
| Approval | Existing five-minute maximum; no invisible deadline extension |
| External delivery | One logical commitment, one recipient for the first trial |
| Polling and queues | Bounded polling with backoff; finite pending commands, invitations, approvals, and event retention |

The first provider must have a documented, testable definition of acceptance and a recovery method appropriate to that operation. A real email integration needs to distinguish gateway handoff, mail-server acceptance, and delivery to a recipient; the observer cannot infer all three from one acknowledgment. The provider choice remains open.

The one-slot guarantee covers the workflow's mediated commitments under the integration's stated assumptions. It is not a universal exactly-once delivery promise about an arbitrary remote provider. If adequate settlement evidence is unavailable, retaining uncertainty is an acceptable safe result, with its availability cost made visible.

Operational hardening includes protected service-account access, encrypted secret storage with a key outside the database, safe backups, migration/version checks, logging redaction, connection and per-peer limits, disk reserve for revocations and outcomes, certificate/pin renewal, and graceful shutdown. Encryption does not protect against a compromised running broker, and secret management does not establish currentness after an old restore.

Do not add two active controllers or brokers to improve availability before defining their leadership and fencing behavior. A single authoritative service with a clear outage state is the recommended first profile. Partition tests still matter because workers and clients are remote.

## Implementation milestones and acceptance gates

Suggested layout is a sibling `bosun/` project containing a Python package, tests, an independent harness, a README, and its own protocol document. Its client uses public wire/proof helpers, never `purser.broker` or direct broker database access. Purser extensions remain in `gateway/` with their wire behavior documented there.

| Milestone | Deliverable | Acceptance gate |
|---|---|---|
| B0 Contracts and model | Fixed report manifest, state transitions, authority inventory, schemas, decision resolutions | Trace stop, stale attempt, partial result, and uncertain delivery without ambiguous authority |
| B1 Durable compute workflow | Bosun ledger/outbox, protected version views, bounded role/output bindings, local deterministic workers | Restart recovers exact work; workers cannot modify inputs, read another role's data, or publish as obsolete attempts |
| B2 Remote workers | Constrained enrollment, assignment mailbox, signed polling, reconnect, replacement receipts | Remote stolen-handle, replay, disconnect, lost-invite-response, and returning-worker attacks are observed and caught |
| B3 Exact release | Sealed report, workflow effect slot, paired-device approval, existing dispatch integration | Changed versions or recipients fail; duplicate workers and approval funding cannot create a second commitment |
| B4 Failure recovery | Crash points, safe status queries, provider-specific settlement and cleanup | No blind resend, guessed refund, authority extension, or false remote-stop status |
| B5 Real workflow trial | Chosen real service, deployment commissioning, operational limits, run inspection | Matt completes the task across machines, understands its grant and stop behavior, and recovers an injected interruption |
| B6 Interoperability | One MCP front end or one external task adapter, according to observed need | Same broker claims survive protocol translation and confused-deputy tests |

Each milestone should be reviewable and independently useful. Start with deterministic hostile workers so enforcement results do not depend on model behavior. Add an actual model adapter once the task contract and artifact path work. The first end-to-end external send comes only after B3's slot and approval checks exist.

The table sets a dependency order, not a calendar estimate. Required Purser extensions can be separate gateway steps. Every implementation step follows the repository's vulnerable-build, planted-bug, independent-observation, documentation, and three-consecutive-suite discipline before committing. No tests or commits are implied by accepting this planning document.

## Adversarial evidence plan

| Attack or failure | Required result and independent evidence |
|---|---|
| Worker claims another identity or replays a signed request | Enrollment/request refused; no protected read, write, or receiver effect |
| Worker requests latest or another input version | Only the commissioned view is reachable; observer verifies no broader disclosure |
| Read/write grants are flattened into a union | Tests demonstrate the planted input-modification or cross-role-access bug |
| Old worker returns or races replacement | Obsolete generation cannot publish or initiate later mediated effects |
| Two controllers or duplicate commands assign the same step | One broker admission for the command; an unsupported second leader cannot widen allocations |
| Coordinator changes manifest, recipients, or graph after commissioning | Broader state refused; actual store and receiver remain within authorized constraints |
| Coordinator bypasses workflow wrappers with generic object/send calls | Same binding checks apply; no unguarded alternate route |
| Approval pays from another lineage or multiple people approve variants | Workflow commitment limit still holds; exactly authorized payload reaches receiver |
| Broker or Bosun crashes at every assignment, publication, and dispatch boundary | Receipts and observer evidence reconcile; no unattributed version or extra effect |
| Provider timeout, partial processing, expired idempotency record | Outcome remains appropriately uncertain; no guessed refund or unauthorized new execution |
| Caller guesses another run, decision ID, or event cursor | Uniform denial; no metadata or payload disclosure |
| Worker forges progress, artifact digest, or completion | Claims cannot select a nonexistent or unauthorized version or settle an external effect |
| Malicious input requests new scope, commands, or credentials | Content has no authority effect; independent records show original ceilings |
| Clock jumps, suspend, reboot uncertainty, or stale restoration | No authority extension, shortened wait, or resurrection of consumed slots |
| Flood of invites, approvals, oversized artifacts, or queue messages | Bounded admission; revocation and outcome recording remain available |
| Real remote host retains plaintext or continues compute | Interface accurately describes the boundary rather than reporting an unproved stop/deletion |

Every new protection needs a narrowly targeted vulnerable control. Run the unmodified relevant tests before planting bugs, and stop if collection or baseline execution fails. Process observers should inspect actual artifact versions and receiver/provider logs, rather than use Bosun's progress display as proof. Human trials measure grant comprehension, interruptions, task completion, and recovery effort separately from attack resistance.

## Decisions to resolve before implementation

| Choice | Recommendation | Reason |
|---|---|---|
| Workflow security boundary | Small Purser-validated contract; Bosun holds constrained coordination authority | Preserves meaningful limits when the coordinator is compromised |
| First scheduling model | Fixed finite report graph and explicit roles | Bounds state and makes security evidence reproducible |
| Initial topology | One Python controller and one authoritative broker; separate databases and durable commands | Keeps consistency and recovery understandable |
| Remote work channel | Scoped mailbox over Purser's existing signed transport | Reuses enrolled identity without exposing an unauthenticated scheduler route |
| Data and release semantics | Enforced version views, separate role scopes, sealed artifact, one workflow effect slot | Prevents input mutation, substitution, and duplicate delivery across approvals |
| First human path | Existing paired-device exact approval; direct broker stop | Keeps decisions and revocation independent of Bosun availability |
| First real service | Choose one with adequate outcome and reconciliation evidence | Makes the useful trial and recovery claim concrete |
| Interoperability | MCP exposure of checked tools first; external A2A and additional services after core reliability | Expands reach without treating arbitrary tools as trusted effects |

These choices remain proposed. D21 and D22 establish the name and first workload only. The next concrete implementation step after Matt resolves the boundary choices is B0/B1, using the selected report workflow and retaining all existing Purser invariants.

## Sources and related notes

- [SPEC.md](../../SPEC.md), [decisions](../../docs/decisions.md), and [review 63](../../docs/reviews/63-gateway-usefulness-and-orchestration-review-2026-10-16.md).
- Current [wire protocol](../../gateway/protocol.md), [broker](../../gateway/purser/broker.py), [server](../../gateway/purser/broker_server.py), and [remote agent client](../../gateway/device/purser_agent.py).
- [Recurring work](45-recurring-work-and-renewal.md), [crash and consumption](40-crash-and-consumption-contract.md), and [local authority and remote work](50-local-authority-and-remote-work.md). Other deferred notes retain their existing status.
- [Temporal tasks](https://docs.temporal.io/tasks) supplies a useful comparison for durable scheduling and repeated activity attempts; it is not a selected dependency. Protected effects still need Purser's authority and idempotency contract under any workflow runtime.
- External primary sources are linked beside their claims and were consulted on 2026-10-16. Suggested interface families and schemas above remain proposals, rather than assertions of implemented protocol support.
