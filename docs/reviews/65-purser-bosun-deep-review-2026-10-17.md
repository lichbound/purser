# 65 Purser and Bosun deep review and agent gateway suitability

**2026-10-17. Review by Codex, requested by Matt.** Implementation findings and test results refer to revision `09131ed` and the gateway working tree reviewed in this chat. They record observed behavior before remediation; this document does not certify the state of later revisions. Architectural recommendations remain for Matt to decide. The current [specification](../../SPEC.md) and [decision log](../decisions.md) remain authoritative.

Purser is a strong systems concept with a credible research prototype. Its most immediately useful role is an agent gateway: give delegated software finite authority, perform its protected effects, and account for what actually happened. Bosun supplies a useful workload and integration test while remaining an ordinary, untrusted client. A confined agent runtime on an existing OS is a practical extension of that gateway.

The next iteration should fix the five findings below, improve recovery and inspection of the existing report workflow, and bring Bosun's actual workers under enforced confinement. These steps would strengthen the current application and establish a concrete foundation for broader integrations.

## Evidence and review scope

The existing Purser suite passed **536 tests in 215.98 seconds**. Bosun passed **161 tests in 188.84 seconds** from an isolated archive of committed revision `09131ed`.

An initial Bosun run in the shared checkout reported two failures while a separate eight-bug mutation run was deliberately changing its source. Matt confirmed that run was intentional. Those failures are excluded from this assessment. The isolated archive avoided interference without stopping the mutation run. Subsequent working-tree changes, including any additional tests, are outside these baseline counts.

Five targeted probes reproduced the implementation findings using synthetic credentials, local test services, and controlled in-process timing or provider behavior. The expiry and post-revocation probes observed requests at a real local HTTP service. The rotation and concurrent-settlement probes used controlled HTTP-client substitutes. These establish specific failure conditions; they are not claims that every finding is directly exploitable through the deployed remote protocol.

The companion [probe script](65-purser-review-probes.py) preserves the reproductions. From the repository root in WSL:

```bash
python3 docs/reviews/65-purser-review-probes.py
```

It imports the existing HTTP test fixture, requires the gateway test dependencies, and prints observations rather than acting as an assertion-based regression suite. It does not read operator credentials or send real mail. Against the reviewed implementation, it printed:

```text
redaction_boundary: credential_prefix_exposed=true
redaction_rotation: old_credential_exposed=true
expiry_during_connect: status=accepted, clock=601.0, requests_observed=1
reconcile_after_revocation: initial=uncertain, requests_first_observed_after_revocation=1
reconcile_race: reserved=-1, spent=2, settlements=2, errors=[]
```

## Implementation findings

### P1 HTTP reconciliation can initiate an effect after revocation

For origins configured with `idempotent=True`, [`Broker._http_reconcile`](../../gateway/purser/broker.py) resends the stored request without checking whether the original authority remains live. The probe modeled an uncertain request that never reached the service, revoked its grant, and reconciled it. The local service then received its first request.

An idempotency key can prevent duplication under a provider's contract. It does not establish that the original request arrived, and a resend can cause the first effect. This is a gap in the revocation guarantee. The current Bosun Gemini configuration uses `idempotent=False`, so that configuration does not take this resend path.

**Recommended remedy:** separate status lookup from effect initiation. A narrowly scoped status query may remain useful after revocation. A resend capable of initiating work needs current authority or a separately authorized recovery rule. The precise recovery authorization contract requires Matt's decision. Preserve the original effect identity and reservation while its outcome remains uncertain.

### P1 Authority can expire during connection setup before transmission

The final check in [`Broker._dispatch`](../../gateway/purser/broker.py) precedes HTTP connection setup in [`HttpClient.send`](../../gateway/purser/http_tool.py). The probe advanced elapsed time beyond the agent grant's 600-second lifetime during connection setup. The request still reached the local service and returned `accepted`.

SMTP has the same structural concern: connection, TLS, authentication, and SMTP dialogue precede message transmission inside [`SmtpReceiver.deliver_mail`](../../gateway/purser/smtp.py). That SMTP case was identified by code inspection rather than a separate timing probe. Blocking setup also holds the broker lock, delaying revocation and unrelated requests.

**Recommended remedy:** move preparation that cannot perform the authorized effect outside the broker lock where possible, then recheck authority immediately before transmitting the effect. Bound the work with an overall deadline. Any failure after transmission might have started must retain the existing conservative uncertainty treatment.

### P1 Credential rotation can expose the previous credential

An HTTP request captures the credential configured when it is prepared. Response handling later calls [`Broker._http_result`](../../gateway/purser/broker.py), which looks up the credential currently configured for that origin. Rotating the credential during the unlocked response wait caused a synthetic response to expose the entire previous credential.

**Recommended remedy:** redact using the credential actually transmitted for that exchange. Credential replacement must not remove protection from responses already in flight. Cover normal delivery and reconciliation, and do not place raw credentials into agent-visible recovery records.

### P2 Truncation before redaction exposes credential prefixes

[`HttpClient`](../../gateway/purser/http_tool.py) reads beyond `MAX_RESPONSE`, but `finish()` truncates the body before calling `redact()`. A credential spanning the truncation boundary is no longer a complete match. The probe exposed twelve characters from a synthetic credential.

**Recommended remedy:** redact before truncating, with sufficient handling for a credential crossing the bounded read itself. Test complete and partial matches around both boundaries, including the token portion of a bearer credential. The existing ordinary echo test does not cover this case.

### P2 Concurrent HTTP reconciliation can settle one reservation twice

Two concurrent [`Broker.reconcile`](../../gateway/purser/broker.py) calls can cross the unlocked HTTP wait and both settle the same uncertain intent. The probe produced `reserved=-1` and `spent=2` for one intent. The HTTP branch lacks the status recheck present in the ordinary receiver branch.

The current server control loop normally serializes reconciliation calls, limiting immediate exposure through that interface. The broker API itself permits the race.

**Recommended remedy:** make settlement an atomic transition from the expected state, updating accounting only when that transition succeeds. Recheck after unlocked work and consider serialization per decision. A provider's deduplication guarantee does not prevent duplicate local settlement.

## Strength of the concept

Purser addresses a concrete problem: fallible or compromised agents need useful authority without receiving unrestricted account access. Shared pools constrain the aggregate consequences of sub-agents, retries, and parallel work. Durable intents and explicit uncertainty prevent a lost acknowledgment from silently becoming permission to act again.

Keeping planning and scheduling outside the broker is a sound boundary. Bosun can make poor plans or waste permitted resources, but it should not gain authority merely because it coordinates the work. Its own identities, assignments, and durable command records are useful additions without making it a trusted approver.

The testing discipline is a strength: hostile processes, independently observed outcomes, vulnerable controls, planted bugs, and repeated suites provide stronger evidence than success-path demonstrations alone. The new findings show an opportunity to exercise every transmission and settlement route, including recovery, credential rotation, and blocking operations inside named phases.

Claims about novelty should remain precise. Delegation, attenuation, authorization decisions, durable execution, and idempotency have substantial precedents. [Cedar](https://docs.cedarpolicy.com/auth/authorization.html) evaluates authorization requests; [Temporal](https://docs.temporal.io/activity-execution) provides durable activity execution with timeout and retry behavior. Purser's strongest contribution is their integration with shared consumption limits, gateway-built effects, current authority checks, and outcome accounting. Industry-wide uniqueness has not been established.

The prototype demonstrates useful mechanisms. Product strength still depends on whether people can express useful tasks with narrow grants, understand approvals and stopping, and recover from failures without excessive intervention.

## Suitability as an agent gateway

**An agent gateway is Purser's strongest current role.** It is useful independently of the OS vision and should remain usable by orchestrators other than Bosun.

Its gateway proposition combines task-specific authority, narrowing delegation, shared allowances, credential custody, structured effect construction, exact human exceptions, and durable accounting. These address security and ordinary operational failures together. A gateway must handle malicious requests as well as crashes, slow services, and lost replies.

The enforcement boundary is decisive. If an agent also holds the service key, unrestricted outbound access, or another direct route to the underlying service, Purser controls only calls routed through it. Cooperative integrations can still be useful, but claims about hostile agents require closing those alternate routes.

The HTTP tool also has a semantic boundary. Restricting method and path does not necessarily restrict what an allowed request body can cause. A grant permitting a POST does not by itself mean "create one draft invoice below this amount." Application-specific guarantees require typed operations and trusted interpretation of their fields.

| Deployment | Assessment |
|---|---|
| Research gateway and controlled personal workflows | Strong fit; demonstrated with real models, remote workers, approval, and mail |
| Small supervised pilot | Sensible next target after the findings are fixed and operational recovery is improved |
| Gateway for existing agent frameworks | Promising; needs a convenient SDK, protocol frontend, and clear connector contracts |
| Public or multi-tenant production gateway | Requires substantial hardening of isolation, admission limits, persistence, and credential and certificate lifecycle |

An MCP frontend could broaden adoption while mapping authenticated clients and tasks onto Purser's existing peers and grants. Protocol task IDs and tool descriptions must not become authority. Preserve credential separation and validate the intended audience of authentication tokens; [MCP's security guidance](https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices) identifies confused-deputy and token-passthrough hazards.

## Boundaries that applications must preserve

- **In-scope misuse remains possible.** An allowed recipient can receive an incorrect or harmful report. Scope enforcement does not establish analytical correctness.
- **Model calls disclose submitted data.** Holding the API key at the gateway does not keep documents away from the model provider. Task setup should make that destination explicit.
- **Retained copies remain outside current-access guarantees.** Revocation prevents future mediated access; it cannot make a remote worker forget data already received.
- **Request counts are not cost or consequence limits.** Tokens, monetary amounts, quantities, and business actions need their own enforceable units and tool semantics.
- **Exact binding is not complete comprehension.** Large-content previews and attachment names need a route to inspect the complete material being approved. A passkey establishes user verification within its protocol; trusted display remains a separate question.
- **Bosun's current workers are not sandboxed.** Process separation and separate state directories do not isolate arbitrary hostile code sharing the OS account.
- **Process-crash evidence does not establish power-loss durability.** The file store writes and renames version files without explicit fsync ordering. SQLite durability alone cannot establish durability of those external files.

## Practical applications

| Application | Applicability at the reviewed revision | Additional work |
|---|---|---|
| Document research followed by a report and approved email | Demonstrated end to end | Fix findings; improve inspection and recovery |
| Bounded model access for agent tasks | Supported mechanism | Explicit disclosure choices; token or cost constraints |
| Versioned drafting and document transformation | Suitable controlled workload | Source references and a better review interface |
| Multiple analysts with separate document access | Supported by the report workflow | Confinement and broader workflow configuration |
| Support triage or incident briefs | Close extension | Ingestion connector, source citations, and quality evaluation |
| Coding agent that publishes one pull request | Plausible next application | Confined execution and a typed repository connector |
| Agent that restarts one named service once | Good OS integration experiment | Narrow privileged helper and independent outcome checks |

The report workflow remains the best immediate practical application. It already exercises private inputs, immutable versions, delegation, model calls, human approval, and an external effect. Make it dependable with ordinary documents, interrupted work, slow services, and real human decisions before expanding its scope.

Other applications could include approved publishing pipelines, temporary contractor access to selected material, bounded maintenance automation, and task-scoped SaaS access. Purser could also provide approval and accounting for conventional automation without an LLM. The common requirement is delegated software performing consequential work under finite authority.

## Additional components to prioritize

**Provider contracts and typed connectors.** Define each operation's account, interpretation, consumption units, receipt, status query, and recovery behavior. An origin-wide idempotency boolean cannot express endpoint differences or retention windows. For example, [Stripe](https://docs.stripe.com/api/idempotent_requests) documents that API v1 keys can be removed after at least 24 hours and that reuse after pruning creates a new request. A sent-folder search likewise needs a provider-specific evidence contract; absence alone must not be treated as proof that mail was never accepted. Persist responses and receipts durably with their outcomes where feasible.

**A confined Bosun runtime.** Connect the gateway harness's confinement discipline to Bosun's actual worker launcher. Keep broker state, credentials, and unrelated worker state out of reach. Bound processes, memory, storage, connections, requests, and pending approvals. Remote-host trust must remain explicit.

**Explicit deadlines and bounded worker recovery.** Advertising effect timeouts would help, but socket timeouts are not necessarily total execution deadlines. The report workflow combines 600-second grants with potentially lengthy sequential model work. Check whether assignments fit remaining authority and explain when they cannot. Extend the existing `Workflow.replace()` into bounded recovery for paused analysts. Keep logical effect identity separate from attempt identity so replacing a worker cannot manufacture a new allowance or resend an unresolved effect under a new ID.

**A task inspector and improved approval surface.** Show delegation, selected versions, remaining allowances, verified artifacts, accepted effects, and unresolved reservations. Separate worker-reported progress from gateway and provider evidence. Show external model destinations and complete approval material. A stop operation should explain what authority ended and what effects were already accepted or remain uncertain.

**A small SDK followed by a protocol frontend.** Make structured requests, stable IDs, typed uncertainty, and recovery helpers convenient. Start with the safe operations already supported. Keep Bosun as an ordinary client and use another small client to verify that the SDK does not depend on its workflow assumptions.

**Deployment hardening and outside review.** Address resource limits, stored credentials, rotation, certificate renewal, recovery notification, power-loss behavior, and protected launch configuration before broad deployment. Freeze a specific version for outside human security review after the immediate defects are fixed.

## Integration with an agent focused OS

The central opportunity is making the task the unit of permission. A task receives selected objects, specific services, finite allowances, and an expiry. Running inside an application should not automatically give it that application's full account permissions.

| Component | Responsibility |
|---|---|
| Person and task interface | Express task bounds, inspect work, approve exceptions, revoke authority |
| Bosun | Persist dependencies, schedule assignments, recover attempts, collect results |
| Confined workers | Compute and request protected operations through their own identities |
| Purser | Decide current authority, perform effects, consume allowances, record outcomes |
| Typed service connectors | Interpret specific actions and provide evidence of their outcomes |
| Host OS confinement | Close filesystem, network, inherited-descriptor, and other bypass routes |

Build this as a runtime on an existing OS first. The Linux harness already provides a starting point; macOS and Windows confinement require their own implementation and evidence.

For the first privileged effect, permit restarting one named test service once during a short window. A narrow helper performs the restart and an independent observer checks the service. Test substitution, revocation during preparation, stale attempts, inherited privileged handles, and alternate routes. The separation between untrusted callers and privileged mechanisms has a useful existing-host precedent in [polkit](https://polkit.pages.freedesktop.org/polkit/polkit.8.html).

A new kernel, broad desktop automation, federation, and an agent marketplace would introduce major new trust and interoperability questions. They should follow evidence that the smaller runtime is useful and dependable.

## Recommended next steps

1. Fix the five findings, add regression attacks and vulnerable controls, and complete the repository's planted-bug and repeated-suite discipline. Exercise recovery and connection phases as well as named admission pause points.
2. Make the existing report workflow recoverable and inspectable, including slow models, interrupted replies, expired approvals, and explicit partial completion.
3. Run Bosun's workers under enforced confinement and test that the gateway is their only protected route.
4. Add one typed connector with a strong receipt and status contract, then expose it through a small SDK.
5. Freeze a version for outside human security review and a small practical pilot.

Measure completion rate, manual interventions, approval burden, unresolved-effect duration, scope actually granted, and behavior after stopping a task. These measurements should determine which broader application receives the next investment. The strongest near-term product direction is a dependable authority gateway that existing agents can adopt, supported by a confined runtime and a small set of well-understood integrations.
