# Purser: the specification

*Formerly note 61; updated through D35-C8 and gateway step 62.* **2026-12-22.** This is the starting point for a new reader. It brings together everything Matt has decided (D1–D35 and the earlier decisions), the agent-gateway direction, and what the prototype has shown. Where an older note disagrees with this one, this one is current. The detailed notes stay as the reasoning behind it; links point to them.

## 1. What this is

**Purser is an authority gateway for AI agents** (D16). It sits between agents and the tools that act for them. Each agent task gets explicit, bounded, expiring, revocable authority. The gateway performs every effect itself, so that authority survives being handed from one agent or service to another, and every effect can be traced to whoever granted it.

**Bosun** is an implemented agent orchestrator built on Purser as an ordinary, untrusted client (D21). Its first workflow splits inputs, assembles a report, obtains a person's approval and delivers it (D22). It now includes confined local workers, remote workers, scheduling, evidence/metrics and versioned durable state; see [its README](Orchestrator/README.md). [Note 64](archive/proposals/64-bosun-capabilities-and-purser-integration.md) records the original proposal, and [review 63](docs/reviews/63-gateway-usefulness-and-orchestration-review-2026-10-16.md) the earlier assessment. Current integration gaps, review and hardware/deployment evidence are tracked in [STATUS.md](STATUS.md).

**What it adds** beyond allow-or-deny on each tool call:

- budgets shared across a whole delegation tree;
- effect accounting: a durable intent, a final check before anything leaves, and "uncertain" as a real outcome;
- effects built by the gateway itself from structured fields;
- attribution attached to every effect.

**Where it came from.** D1 chose to build Purser as an authority layer on Linux, and D13 made the agent gateway its first workload.

**Status.** The core claim is *enforced in a bounded experiment*. A working implementation (`gateway/`; [dated validation](STATUS.md#implementation-and-verification)) shows it on one mediated path against sandboxed hostile processes, including crashes and restarts. Nothing here is production software.

## 2. People and roles

Four principals, never merged in the system's own model even when one person holds several roles ([note 02](docs/design/02-principals.md)):

| Principal | Holds |
|---|---|
| **Owner** | Authority over what the machine is permitted to be, including changes that can break it |
| **Operator** | The right to act inside an envelope the owner signed; can't widen it (D4) |
| **User** | The right to work within what's granted |
| **Agent** | A delegation, not an account: a scope, an expiry, and a named delegator |

**The collapse rule (decided):** every mechanism must disappear when owner and user are the same person. On a personal machine there are no governance prompts. A feature that fails this test is labeled enterprise. There are three decided exceptions:

- irreversible actions still need confirmation with fresh authentication;
- recovery is set up once, at first setup;
- granting scope to an agent stays visible, because deciding what software may do is the point.

**Limits on the owner (decided).** When owner and user are different people:

- system state: the owner acts alone;
- the user's space: the owner may act, but always with notice;
- camera, microphone, screen, input, and clipboard: the owner's policy *and* the user's own grant.

These guarantees hold only while the trusted base is unmodified (D11). An owner who replaces the core or firmware can get around them.

**Owner only (decided):** ownership, keys, deleting audit or rollback history outside the retention rule, retention changes, trusted time, firmware, and kiosk designation. Operators can never be delegated these.

## 3. The authority model

### Grants and handles

A program holds **handles**, unforgeable tokens for specific authority (D3). Each handle records:

- what it allows: operations, objects, recipients;
- its parent;
- its deadline;
- its budget pools;
- an optional cap on recipients per message (D14).

**Holding a handle is not enough.** It is checked against current state every time it's used, not only when work was admitted.

The rules:

- **Narrowing only.** A derived handle can never exceed its parent in operations, objects, recipients, lifetime, or recipient cap. Anything left out is *absent*, not inherited.
- **Bound to the holder.** A handle works only on the connection it was issued to. A stolen handle is useless.
- **Revocation cascades.** Revoking a handle ends every handle derived from it, at their next check. A delegator can revoke one delegate without ending its own authority.
- **Elapsed time (D7).** Deadlines count elapsed time, including sleep and power-off. If the clock can't be trusted, dependent work *pauses*. A password can't confirm the date.
- **Scope and lifetime are separate (D6).** Whether a grant survives logout is fixed when it's created. Recurring work has a finite overall period.
- **One way of deciding (D12).** The owner's signed declaration sets policy. Runtime state (live grants, revocations, spent budgets, the clock) is kept separately and protected. Rolling back a declaration never revives a revoked grant or a spent budget.

### Reversible changes, leases, and requests (decided)

- **Reversible changes run under a lease.** A lease is a standing pre-authorization in the owner's signed declaration, checked mechanically, with nobody approving at the moment of action. "Reversible" means the state lands in the versioned store.
- **Irreversible and rare changes need a request.** This is group A. On a personal machine a request becomes a confirmation with fresh authentication. Group A is accepted as comprehensive:
  1. destroying or replacing the owner's keys;
  2. transferring ownership;
  3. deleting audit records outside the retention rule;
  4. discarding rollback history outside the retention rule;
  5. destroying data outside the versioned store;
  6. re-keying or destroying disk encryption;
  7. changing hardware-held state (firmware, boot chain, security chip);
  8. changing authority itself.
- **Irreversible but routine changes** (pruning on a schedule, reboots, one-way migrations) go under a rule the owner signed in advance.
- **Effects that leave the machine** (sending data out, purchases, disclosure, printing) are bounded by **scope and provenance**, not by requests. Requests at that volume would turn approval into a reflex.
- **User data is never reverted automatically** once new data has been written. Unclassified app storage counts as user data.
- **Held leases.** A lease that produced user data is held until someone ratifies or declines it. Holding keeps the app and its data. It does **not** extend background authority.

### Sessions (decided)

A user's rights are tied to an authenticated session:

- **Locking** keeps the session but suspends anything needing fresh authentication.
- **Logging out or shutting down** ends it.
- The owner can set a maximum session length.
- Agents can work outside sessions, within their grants.

### Apps (decided)

- A program starts with only its own storage.
- **Picking a file grants access to it.** Everything else a program can reach is a delegation.
- Narrow delegations come with the install lease. Broad ones are a request. On a personal machine, a new or widened broad grant needs fresh authentication tied to that exact grant (D5).
- Narrow versus broad is decided by *how* the access was granted and *what it reaches*, never by the app's own description.

### Recovery (D8, amended)

- Recovery through the system is always recorded. Copied recovery material can be used outside the system, and the system can't record that.
- The default is immediate offline self-recovery.
- After a restore, old grants never wake up.
- **For the gateway's people (D20):** the operator may enroll a person's first key. Every later key comes from a signed action on one of the person's active devices, or from recovery: the operator starts it, it waits 72 hours of elapsed time, and any device the person still has can cancel it. D8's immediate offline self-recovery is about an owner and their own machine; a gateway person depends on an operator, so the wait is what stands in for the person's presence.

## 4. Agents

**An agent may never (decided, items 1–7 of [note 05](docs/design/05-agents-and-provenance.md)):**

1. complete a group A action (it can prepare one; a person confirms);
2. grant authority;
3. widen its own scope or extend its own expiry;
4. pass on more than it holds;
5. keep a right its delegator has lost;
6. act as a person;
7. hold open-ended outbound access together with a standing delegation over user data it didn't create.

**Ratification (decided):**

- A signed rule may ratify an agent's change.
- An agent never ratifies a change in its own delegation chain.
- An independent agent may ratify another's reversible change only if the owner turns that on.

**An assistant inside an app (D10)** runs in a context separate from the app's other permissions, wherever its scope is promised.

## 5. Services and effects

**When a service acts for a caller (decided, S1–S7):**

- the system attaches the caller's identity and delegation, which can't be forged or omitted;
- callers hand over objects, not names;
- what a request may do is the overlap of the service's authority and the caller's;
- agents may call only services that enforce delegations;
- a service's own grant is the ceiling;
- both ends record what happened.

**How the prototype enforces this.** A **trusted broker performs every effect.** No agent or service process holds a path, a file descriptor, or a network route. The rules for an effect:

- **Writes** are checked at admission and again at commit. The journal records the intent before publishing. Each stored version names the decision that produced it.
- **External sends** are checked three times: at admission; at commit, where the budget is reserved and a durable intent recorded in one step; and again just before handoff. A revocation that lands just before handoff cancels the send and releases the budget.
- **Uncertain outcomes** keep their budget reserved and are never resent automatically. They are settled only by the receiver's own answer.
- **Operation IDs** are scoped to the delegation lineage. Repeating one returns the original status and never acts twice; reusing it with different content is refused.
- **Budgets are shared** across children, siblings, forks, and repeated issuance, and are identified by policy, not by caller.
- **The journal** keeps a protected reserve, so revocations and outcomes are recorded even when new effects are refused.
- **After a crash**, nothing is doubled, nothing is refunded on a guess, and no stored version is ever unattributed.

## 6. The agent gateway

The prototype maps directly onto a gateway ([note 59](docs/design/59-service-experiment-results.md)):

| Prototype | Gateway |
|---|---|
| A connection | One agent task or sub-agent |
| A root handle | A task grant: these tools, these resources, this budget, this deadline |
| Deriving a handle | Delegating a narrower slice to a sub-agent |
| Reads and writes | Document tools |
| Sends | Tools that act outside: email, HTTP calls, payments |
| Reconciliation | A tool provider's idempotency or status answer |
| The journal | The audit trail: which agent did this, on whose authority, within what limits |

**The rule for every tool:** agents supply structured fields, and the gateway builds the actual effect itself. Checking a declared field and then passing the agent's raw request through can't be made safe.

**The mail tool** is the first instance ([report](gateway/reports/gateway-1-mail.md)):

- strict address rules, rejecting anything ambiguous, compared in one lowercased form (D15);
- every recipient in To, Cc, and Bcc checked against the grant;
- attachments pinned to the version admitted;
- the gateway composes the message, with Bcc only in the envelope;
- the composed message is read back with a mail parser before handoff;
- one budget unit per message, with an optional recipient cap (D14);
- through a mail server, a receipt (the server's reply) and an evidence contract (D26): the gateway Bccs the sending account itself, with a `Message-ID` agents can't predict. An uncertain send is settled `accepted` only by finding that copy over IMAP and reading it back in full. Not finding it settles nothing, and mail is never resent ([report](gateway/reports/gateway-25-mail-evidence.md)).

**A person can approve one exact effect outside a grant.** An agent asks for approval of a specific mail, plain send, or document write, for an operation it already holds. The gateway records it exactly, and only the delegating person can approve it, within their own authority: the grant they hold or, under a root they signed themselves, their own envelope and documents (D19-C1, [report](gateway/reports/gateway-67-approve-own-limits.md)). A request nobody could approve is refused at once. The approval is single-use, expires, and is bound to that requester and that exact content ([report](gateway/reports/gateway-4-approval.md)). Agents never approve. Each decision is signed with the person's own key over the exact effect **and the exact text they were shown**, so neither control of a connection nor a misleading display can win an approval ([reports](gateway/reports/gateway-8-display-keys-tls.md)). Document changes are shown as diffs. A lost key can be revoked, which voids what that person approved but hasn't been used.

**Agents can see their own limits.** `handle.describe` shows a holder what its handle allows, how many sends are left, and how long it has.

**Purser runs as a service** (D28, note 66; [report](gateway/reports/gateway-27-service.md)). `purser.service` starts on its own under systemd in WSL:
- its state and TLS certificate are kept across restarts, so agents keep their pin;
- it uses the real clock;
- the operator controls it through an owner-only socket and `purser-admin`, which take operator operations only. The lab's test-only operations (pause points, clock changes, attaching a peer under a name, the unfiltered journal) are refused and journaled.

Before configured cutover, the operator issues interim roots. With explicit
root-request caps, enrolled clients request scope and the named person signs its
exact display; issuance is atomic and account-bound. Operator root issuance and
invitation are then refused, including after configuration removal. Existing
grants keep their expiry/revocation rules ([step 36](gateway/reports/gateway-36-signed-roots.md)).

In signed mode, person-account additions/imports, rotations and adoption of
interim accounts also require the owner's exact signature. Credentials are
sealed in pending state and cannot authenticate until approval. The signature
binds encrypted bytes, account revision, credential version, settings and decision;
installation and consumption commit together. An emergency operator revocation
stops immediately, is explicitly audited, and invalidates older pending changes,
including after a repeated stop. Owners can sign revocation themselves. Service
accounts remain operator-managed ([step 37](gateway/reports/gateway-37-signed-accounts.md)).

The standalone person helper now monitors waiting work without an open browser.
It submits generic macOS notifications and keeps recovery/outage warnings visible
in the page and terminal. Its passkey chooser supports this PC's local provider
or a nearby phone through browser-led QR authentication. Pairing, required user
verification, exact scope signatures and pinned TLS remain the same. Native
Windows/iPhone QR and macOS visible delivery need hardware verification
([step 38](gateway/reports/gateway-38-device-notices.md)).

**An SDK for agents** (D27, [report](gateway/reports/gateway-26-sdk.md)). `purser_client` is a small Python library that speaks only the wire protocol:
- effects return typed outcomes, with `uncertain` a value rather than an error;
- a lost reply carries its operation ID, and nothing is resent behind the caller's back;
- operation IDs are required, and built stably from the caller's own names;
- the gateway's certificate is pinned.

Its second client, an expense filer with no orchestrator, files once and mails once however often it's killed and rerun. The remote agent CLI and the lab's client are built on it; Bosun keeps its own.

**An MCP frontend** (D29, [report](gateway/reports/gateway-29-mcp.md)). `purser_mcp` is one Purser agent as an MCP server, so agent frameworks call Purser as ordinary tools:
- the model sees tools, never a handle or credential;
- refusals come back as readable tool results;
- operation IDs come from each call's exact content, so an identical call acts once.

**Explicit client onboarding** ([step 39](gateway/reports/gateway-39-client-onboarding.md))
adds request/status/adopt tools on the existing signed-root operations. The person
can invite a fresh client with no operations through a signed device session;
the client requests exact finite scope and the person signs it separately.
Observing approval never adopts authority. Explicit adoption is persisted per
identity/task, and every mutation is bound to its original authority before the
wire. A killed/restarted client keeps that binding after new authority is adopted,
so old held work never moves onto a fresh root. No automatic renewal/fallback,
operator access, signing tool or credential management is added to MCP.

**The first client is Bosun** ([`Orchestrator/`](Orchestrator/README.md)), an orchestrator that uses Purser as an ordinary, untrusted client.
- **Its report workflow:** two analyst agents, an assembler, and a sender, each a worker process holding its own Purser key, one of them on another machine.
- **The analysts:** each is a model loop (Gemini, function calling). Its only tools are reads through Purser and handing in its draft, and its model calls are `http.send` to one endpoint with its own call budget. Purser holds the model key.
- **The send:** the report goes to the person's inbox, outside the run's grant, so it needs the person's approval.

The earlier real Bosun runs reported no authority bypass and found timing bugs on Bosun's side ([run report](Orchestrator/reports/agents.md)). Current standing-service setup still uses interim operator provisioning; signed-root adoption/renewal remains [W05/X01](STATUS.md#bosun--purser-integration-requests). This is a client integration gap, not permission to reopen operator issuance after cutover.

**What a gateway doesn't do: judge content.** An agent allowed to email the accountant can still email the accountant the wrong thing. The gateway limits where, how much, and until when, and it records who.

## 7. Evidence

Labels are from [note 34](archive/proposals/34-enforcement-and-evidence-map.md): *specified* means written down; *modeled* means a model catches violations; *enforced in a bounded experiment* means hostile processes couldn't get past it, with independent observation and caught vulnerable controls.

**In short:** authority, budgets, revocation and attribution hold against sandboxed hostile agents, across real processes, crashes and parallel load. Mail, HTTP, approvals and the portal have each also been used for real, by one person. Nothing here has had an outside human security review, power was never cut, and typed Stripe and GitHub calls have only met a stand-in.

### Core authority

What a grant allows, and that it holds down a chain, across retries, crashes and races.

| Claim | Evidence |
|---|---|
| Scope, deputy, and substitution (T1) | Enforced |
| Forgery and replay, including across restarts (T2) | Enforced |
| Revocation and expiry at commit and handoff (T3) | Enforced |
| Attribution through a chain of handoffs (T4) | Enforced |
| Shared budgets across forks and races (T7) | Enforced |
| Lost acknowledgment and crash recovery (T8, T9) | Enforced (process kill, not power loss) |
| Unsupported callers; lease-bound authority (T5, T6) | Partly |
| Object views: a write scope narrower than the read scope, and inputs pinned to one version; both inherited and never loosened by delegation | Enforced ([report](gateway/reports/gateway-15-object-views.md)) |
| Reconciliation lookups (`status.get`) answer only the lineage that made a decision; anything else looks like an unknown ID | Enforced ([report](gateway/reports/gateway-14-status-access.md)) |
| The lineage view (D25): a holder sees the grants below it and every effect decided under it, with outcome and reservation, even after revocation; never siblings, ancestors' bounds, or handles | Enforced ([report](gateway/reports/gateway-24-lineage-view.md)) |
| Recoverable commands: every mutating operation can be found again by its ID (sends, writes, issuance, approvals), only within the lineage that made it; lost invitation codes are reissued, never returned | Enforced ([report](gateway/reports/gateway-19-recoverable-commands.md)) |
| Operation IDs on writes: a retry after a lost reply or a crash returns the first result instead of writing twice | Enforced ([report](gateway/reports/gateway-16-write-ids.md)) |
| Approved effects count against the requester's own limits as well as the approver's budget (D23) | Enforced ([report](gateway/reports/gateway-17-requester-pools.md)) |
| Concurrency: shared budgets, operation IDs, single-version writes, and revocation hold under parallel requests; a stalled or slow peer doesn't block others | Enforced ([report](gateway/reports/gateway-3-concurrency.md)) |
| Elapsed time and pausing on an uncertain clock (D7): deadlines pass in real time and carry on through a crash; a reboot pauses deadline-bound work until the machine's time agrees with network time, or the operator confirms it (`purser-admin clock confirm`); estimated time ends authority but never counts toward a wait | Enforced on a real clock ([report](gateway/reports/gateway-11-real-clock.md), [the command](gateway/reports/followup-2026-12-23-clock.md)). Real reboots of a virtual machine paused work, and went on by network time and by the command (2026-12-23); a paused virtual machine is simulated only |

### Effects: mail, HTTP, typed operations and files

What the gateway does for an agent, and how it knows what happened.

| Claim | Evidence |
|---|---|
| Mail recipients and header injection | Enforced for the mail tool |
| Real mail through a mail provider (SMTP with STARTTLS required, server certificate checked, configured sender); refusal before the message is a failure, a lost reply after it is uncertain | Enforced against a local mail server ([report](gateway/reports/gateway-21-real-mail.md)); Matt's first real send through iCloud arrived (2026-10-16) |
| Mail's receipt and evidence contract (D26): the receipt is journaled; an uncertain send is settled only by the provider's copy to the sending account, read back in full; a forged copy under the decision ID, a differing copy, an unreachable or wrongly certified mailbox, or no copy settles nothing; nothing is resent | Enforced against a local mail server and mailbox ([report](gateway/reports/gateway-25-mail-evidence.md)); not yet run against iCloud |
| The HTTP tool: endpoints scoped by method and path at segment boundaries; strict URLs; the gateway holds and adds the credential and redacts it from responses; no redirects followed; budgets, idempotency, and uncertain outcomes as for any send | Enforced against a local web service ([report](gateway/reports/gateway-13-http-tool.md)). Used against a real API: Gemini, with the key held by Purser and sent as a header, through Bosun's agents (2026-10-16) |
| HTTP results separate delivery (`accepted`) from what the service said (`succeeded`, `refused`, `failed`, `redirected`) | Enforced ([report](gateway/reports/gateway-18-http-outcome.md)) |
| Effects within a known time: HTTP and mail each have a setup deadline and a reply deadline, enforced by shutting the connection, and `hello` reports the bound; versions are synced to disk before `publish` returns; the sandboxed mail adapter renders from the configured sender | Enforced ([report](gateway/reports/gateway-23-deadlines-durability-sender.md)); power loss argued from sync order, not tested |
| Review 65's findings fixed: a reconciliation resend needs live authority (D24); authority that ends while connecting stops the effect, and connecting holds no lock; responses are redacted with the credential sent, before truncation; an uncertain effect is settled once under concurrent reconciliation | Enforced ([report](gateway/reports/gateway-22-review-65-fixes.md)) |
| Idempotency for real APIs (D29): a credential's idempotency window ends resends once the origin may have forgotten the key; keys are unique per gateway instance, so two gateways never share one; the expense filer files Stripe invoice items (form-encoded, cents, the gateway's key) | Enforced against the lab's web service ([report](gateway/reports/gateway-28-stripe-window.md)). Ran for real against Stripe's test mode (2026-10-19): one invoice item, which Matt saw in Stripe's dashboard, and the summary mail he received; the identical rerun filed and mailed nothing more |
| Typed operations and spend pools (D32-C2, step 44): Stripe invoice items and Gemini calls are built by the gateway from checked fields, never from an agent's body; limits narrow on delegation; per-currency spend pools are shared down the tree, reserved at commit and held while uncertain; a signed root grants the typed operation, never raw access to its endpoints; the envelope covers each operation's endpoints | Enforced in-process and across processes through the SDK and the MCP tool, against the lab web service's own log, each with its own broken build ([step 44](gateway/reports/gateway-44-typed-operations.md)). Not run against Stripe or Gemini |
| A typed Gemini call reaches the model and nothing else (step 62): no web search, link fetching, code or other tool run by Google, and no linked files, in contents, the system instruction or a function's response; anything unknown is refused | Enforced against the lab web service, one broken build, planted bugs caught; the list was checked against Google's published schema, and real Gemini was not called ([report](gateway/reports/gateway-62-review-findings.md)) |
| Mapped directories and GitHub operations (D32-C3, step 45): a mapped directory's plain files are owned documents; links, hidden names, devices and escapes are never followed or mapped; an outside edit becomes its own version before any read or write; a write replaces the real file atomically only while it holds the expected content, keeps the prior version, and a crash between file and store is attributed by content hash; GitHub issues, comments and pull requests are typed operations with repository and base-branch limits, and nothing is pushed | Enforced in-process against real files and the durable store, on a real service through `purser-admin` and an SDK agent, and against the lab web service, each with its own broken build ([step 45](gateway/reports/gateway-45-connectors.md)). Not run against GitHub |
| New files (D32-C5, step 68): an agent adds files only in the one mapped folder its person signed for, and only as many; nothing is ever replaced, even by a file that appears at that moment; links and hidden names are refused; the count is shared with the person's root and held through a crash; no other grant gains the file | Enforced in-process against real files and the durable store, and through the portal and the MCP server on a real service, each protection with its own broken build ([report](gateway/reports/gateway-68-file-creation.md)) |
| Untrusted tool adapters: misrendered output is cancelled before handoff; a stuck adapter holds up only its own send | Enforced for the mail adapter |

### People, approvals and devices

Who may approve, on what device, and what they're shown.

| Claim | Evidence |
|---|---|
| Human approval: only the delegating person approves, signing with their own key; single use; bound to the requester, the operation, and the exact effect; never widens operations or creates standing authority | Enforced for mail, plain sends, and writes ([report](gateway/reports/gateway-6-approval-beyond-mail.md)) |
| One effect outside a signed grant (D19-C1, step 67): the person who signed the root can approve it within their envelope and the documents they own or were shared, checked at request, decision, commit and handoff; no other operation, account or attachment, no raw HTTP over a typed operation; not for someone else's root; the signed text says it's outside the grant | Enforced in model tests, and through the portal over HTTPS with a software passkey, each control against its vulnerable build ([report](gateway/reports/gateway-67-approve-own-limits.md)). Not on a real phone |
| A person's devices: kept across restarts; each device added only by the person's own signed action or by recovery after a cancellable 72-hour wait; a removed device stops at once, connections included, and its unused approvals are voided | Enforced ([report](gateway/reports/gateway-10-devices-recovery.md)) |
| The person's key as a passkey on their own device: user-verified, bound to the decision, the page, and the site; enrolled by a one-time, rate-limited pairing code over pinned TLS | Enforced with a software passkey ([report](gateway/reports/gateway-9-passkey.md)); Matt approved a real mail with Touch ID on his Mac (2026-10-16) |
| Person-signed roots (D28): exact signed scope; configured caps and account eligibility; one shared pool and one issuance; client session binding; signed root revocation; durable cutover from operator issuance | Enforced against software passkeys, the standalone device helper and SDK on disposable services ([step 36](gateway/reports/gateway-36-signed-roots.md)); live cutover and native-device proof remain pending |
| Recipient/endpoint envelopes (D31(4), D31-C1, step 42): a signed root names only recipients and endpoints its person's envelope covers; no envelope means none; a domain pattern matches exactly its domain; public-provider patterns only when named under `public_domains`; delegation narrows a domain to addresses, never back; the current envelope is rechecked at admission, commit, before handoff, in approval coverage and before an HTTP reconciliation resend (step 46), so tightening it stops live roots and held resends; interim issuance names addresses only | Enforced in-process, each with its own broken build, against the receiver and a local web service; signed-mode service processes configured with envelopes ([step 42](gateway/reports/gateway-42-envelopes.md)). Not run on the live service or real devices |
| Document owners and shares (D31, step 41): signed roots reach only owned or shared documents, at the needed level; owner-signed shares with explicit re-share permission, never wider; revocation cascades; each root's exact basis is rechecked at admission, write commit, before mail handoff and in approval coverage; a new share never revives an old root; owners never reassigned | Enforced in-process, each with its own broken build, and on a disposable signed-mode service through the device helper's passkey flow with SQLite observation ([step 41](gateway/reports/gateway-41-object-ownership.md)). Recipient/endpoint envelopes (D31(4)) are the next step |
| Owner-signed accounts (D28/D30): sealed pending credentials; exact owner consent; atomic activation; revision-bound emergency stops; private views and replay-safe decisions | Enforced through disposable services, the CLI and device helper, synthetic HTTP/SMTP providers and schema-5 state written by released code ([step 37](gateway/reports/gateway-37-signed-accounts.md)); no live upgrade |
| Accounts (D30): person ownership and named grants; narrowing; service people/operation/endpoint policy and one shared pool across people; account-bound approvals and effects; CLI-only management and readonly account health/pane | Enforced against synthetic providers and disposable services; saved pre-account requests retain their IDs and reservations ([step 35](gateway/reports/gateway-35-accounts.md)). Live service not upgraded |
| Device notices and PC passkeys (D28): read-only background monitoring; recovery warnings independent of grant expiry; private/deduplicated/retried notices; local or nearby-phone chooser; loopback page boundaries | Enforced through synthetic services, software passkeys, an independent JavaScript page probe and a captured native adapter ([step 38](gateway/reports/gateway-38-device-notices.md)). No live enrollment, native Windows/iPhone QR demonstration or macOS visible-delivery proof |

### The portal and the operator's pane

Reading and deciding from a phone, and watching the service.

| Claim | Evidence |
|---|---|
| The person's portal, read-only (D33, step 47): sign-in only with an active passkey device enrolled for the portal's exact relying party and origin, user-verified, over a single-use challenge; identical, unjournaled failures; hashed in-memory sessions ending idle, by age, at sign-out, at restart and at once on device revocation; each view the session's own person's, never a handle; exact Host, POST Origin and header; TLS 1.3 | Enforced in model tests over real HTTPS and in service process tests, each against its vulnerable build ([report](gateway/reports/gateway-47-portal.md)); not yet on a real phone (W10) |
| Adding a phone on the portal (D33-C1, step 48): a device added under a person's own device's window is pending, signs nothing and can't sign in until confirmed on an enrolled device showing its key fingerprint; unconfirmed devices lapse after 10 minutes and are discarded at restart; the same rule holds for wire pairing; the passkey's creation is checked (type, challenge, origin, relying party, presence and verification, credential ID, ES256) before the single-use code is spent; the code rides in the link's fragment | Enforced in model, QR and service process tests, each control against its vulnerable build ([report](gateway/reports/gateway-48-phone-enrollment.md)); QR codes decoded back exactly by zbarimg across versions 1–10; not yet on a real phone (W10) |
| Notices to a person's devices (D33-C2, step 49): Web Push only to known push services over HTTPS (never an address, a lab host or a redirect target in production); one fixed generic text per kind, encrypted to the device and padded to one length; at most one "waiting" notice every 2 minutes and never twice for the same items; recoveries loud and repeated; subscriptions end with their device or a 404/410; failures never touch authority | Enforced in model tests against a lab push service that decrypts and checks VAPID independently, and in a service process test, each control against its vulnerable build ([report](gateway/reports/gateway-49-push-notices.md)); no real Apple or Google delivery yet (W10) |
| A failed notice stays due (step 52, review I1): what a device has been told changes only when the push service accepts the notice; after a failure the same notice is tried again a minute later, for waiting items and recoveries alike | Enforced in model tests with a push service that fails and then recovers, against the vulnerable build that records before delivery ([report](gateway/reports/gateway-52-push-delivery.md)) |
| Deciding and acting from the phone (D33-C3, step 50): every decision or action is a fresh passkey signature by the session's own device over the same message the device helper signs, bound to the gateway's full text and the choice; "stop everything" revokes exactly the roots its signed text lists; removing the last device is warned in the signed text | Enforced in model tests over real HTTPS for approvals, root requests and account changes, and in a service process test (notice, then approval, then the effect), each control against its vulnerable build ([report](gateway/reports/gateway-50-phone-decisions.md)); not yet on a real phone (W10) |
| A person's first key in the portal (D35(3), step 55): a first key made in the portal is pending until the operator compares the fingerprint the phone shows and confirms it; `person add` opens a portal-only window, refuses anyone ever enrolled without starting a recovery, and asks only about a key made with its own link; a declined key is discarded; a key never confirmed doesn't count as enrolled; "Add a device" in the portal opens a window only on the device's fresh signature, and what it adds waits for that person's confirmation; the getting-started checklist shows only the session's own person | Enforced in model and process tests against a real service with `purser-admin` as its own process and software passkeys, each control against its vulnerable build ([report](gateway/reports/gateway-55-first-person.md)); not yet on a real phone or a fresh machine |
| Connecting an agent from the portal (D35-C2, step 56): one signed `invite_agent` makes a root of the person's holding only `derive`, ending with its 600 s single-use invitation, whose grant has zero operations; the code is shown once, to the signing device only; the name is rechecked at signing; revoking that root closes an unused invitation; the agent can only ask, by a root request the person signs on its own; the Agents view and checklist show only the person's own | Enforced in model and process tests against a real service, with `purser_agent.py enroll --invitation` as its own process and software passkeys, each control against its vulnerable build ([report](gateway/reports/gateway-56-connect-agent.md)); not yet on a real phone |
| The operator beside the portal (D33-C4, step 51): the operator pane stays a separate localhost page over the owner-only socket; it shows the portal's sessions, notices and every person's devices without tokens, hashes, endpoints, keys or credential IDs, and can only sign people out (typed confirmation); the portal never links to it | Enforced in model and service process tests, the pane's HTTP included, each control against its vulnerable build ([report](gateway/reports/gateway-51-operator-beside-portal.md)) |
| Watching a running service (D28, phase 2): the operator's views never carry a token, key, or credential; the pane serves only a signed-in browser on localhost, refuses other Host names and every method but GET, and shows agent-supplied text as text | Enforced against the service and pane processes ([report](gateway/reports/gateway-30-operator-pane.md)); rendered in a browser with a hostile mail subject, nothing ran |
| The pane's sign-in carries no cookie (step 32): the token travels in a link fragment and an Authorization header, kept in the tab's own storage, so no other local server receives it | Enforced against the pane process; checked in a browser on the live service ([report](gateway/reports/gateway-32-pane-token.md)) |

### Agents and their connections

How an agent is admitted, and what a hostile one can hold up.

| Claim | Evidence |
|---|---|
| Remote sessions: a key-bound identity; stolen handles, forged proofs, and replayed or tampered requests refused | Enforced over TLS 1.3 with a pinned gateway certificate; a relay in the middle reads nothing |
| Inviting remote agents: single-use, expiring, no wider than the inviter, never an existing name; the agent's key stays with the agent | Enforced ([report](gateway/reports/gateway-12-invitations.md)) |
| Sandbox: no route out but the broker socket | Enforced on WSL2 with bubblewrap |
| Hardening (D32-C1, step 43): delegation depth, open approval requests per lineage, undecided root requests per client, and remote connections per peer and in total are bounded, each answered with a typed refusal; an unauthenticated caller over the total is closed before any handshake and counted, never journaled; an optional read budget is shared down the delegation tree and spent before a read's bytes are returned; the journal is indexed rather than held in memory, and each entry records elapsed time with its certainty and host UTC | Enforced in-process and against a real service over TLS, each limit and the read budget with its own broken build ([step 43](gateway/reports/gateway-43-hardening.md)). Journal time is a record, not a protection |
| A peer that is slow or hostile holds up only itself (step 62): a mail server slow to take a message doesn't delay a revocation, and authority that ends during the upload stops the mail before its end is sent; a connection must sign in within 10 seconds, and at the total the oldest one that hasn't makes room, so strangers can't keep an agent out; replies kept for a repeated request are bounded | Enforced over real SMTP and TLS connections, five broken builds, planted bugs caught ([report](gateway/reports/gateway-62-review-findings.md)) |
| The agent SDK (D27): typed outcomes; no hidden resend; required, stable operation IDs; a pinned certificate checked before anything is sent; features gated by `hello`. Its second client, killed while its HTTP filing and while its approved mail were handed over, finishes on rerun with one filing and one mail | Enforced against the gateway process over TLS, observed in the expense API's and receiver's logs ([report](gateway/reports/gateway-26-sdk.md)) |
| The MCP frontend (D29): one Purser agent as an MCP server over stdio; an identical tool call acts once; refusals are tool results; approvals go through the person's signature; no handle or credential reaches the model | Enforced against the gateway process, driven over stdio as a client does ([report](gateway/reports/gateway-29-mcp.md)). Ran for real (2026-10-19): Claude Code, through `.mcp.json` and `wsl.exe`, read Matt's notes on the running service and mailed him a summary within its grant; Matt received it |
| Explicit MCP/client onboarding (W03): zero-operation invitation, exact scope request, read-only status, explicit live-grant adoption, private durable state and original-root retry bindings | Tested through software passkeys, the real MCP stdio process and independent synthetic-provider/SQLite observations, including killed processes and held reservations ([step 39](gateway/reports/gateway-39-client-onboarding.md)); native hardware and live rollout remain separate |

### Running and keeping the service

Setup, secrets, upgrades and recovery.

| Claim | Evidence |
|---|---|
| The standing service (D28, phase 1): starts alone; state and certificate survive restarts; one process per state directory; the operator socket is owner-only (mode and peer credentials) and refuses every test-only operation, journaling the refusal; credentials are used but never journaled or shown; no handle leaves the gateway; a root revocation stops its agents | Enforced against the service process, observed through file modes, the state database, and a real SDK agent ([report](gateway/reports/gateway-27-service.md)). The step-27 report predates the later live-service MCP/pane demonstrations; the current installed unit/build/configuration has not been audited for this reconciliation ([deployment knowledge](STATUS.md#implementation-and-verification)) |
| A service that settles and checks itself (D28, phase 3): uncertain effects settle on a timer by the same rules as the operator's reconcile; health checks reach the mail server, mailbox, and HTTP origins without an effect; the pane's buttons can only stop or observe, and another site can't press them | Enforced against the service and pane processes and the lab's mail server and mailbox ([report](gateway/reports/gateway-31-settling-health-buttons.md)) |
| A read-only setup check (step 53): `purser-admin check` reports what would stop a start or is unsafe (settings, file modes, certificates and their names and expiry, schema, Locker, clock, envelopes, owners, mounts, held effects, account health, portal and notices), with or without a running service, changing nothing and showing no secret | Enforced in service process tests, including that the state directory and journal are unchanged afterwards ([report](gateway/reports/gateway-53-check.md)) |
| A guided first configuration (D35(2), step 54): `purser-admin init` checks the machine read-only and prints, never runs, the system commands that fix it; never invents root request caps; never opens a credential file; writes `service.json` (0600 in a 0700 directory) only if the service's own offline check passes on a staged copy; refuses existing state; `install.sh` starts the service only after it | Enforced in process tests with fake system tools and an audit hook, each control against its vulnerable build; the real service starts from the written state in signed mode ([report](gateway/reports/gateway-54-init.md)). Not yet run on a fresh machine |
| One-command setup (D36(1)–(3), step 64): `purser-admin setup` makes only the system changes it listed, only after a yes; shows every setting; never falls back to the lab Locker; leaves a gateway it didn't start alone; leaves no mail password behind; resumes after a stop; and calls itself finished only when `check` has no failure | Enforced in process tests with stand-in system tools, a real service and a software passkey, each control against its vulnerable build ([report](gateway/reports/gateway-64-setup.md)). Run once on a fresh Ubuntu 26.04 VM with an emulated TPM |
| People and their agents (D36(4), (5) and (7), step 66): `purser-admin person add` sets a new person's limits before their link exists. A first access picked while connecting an agent is held to what a request would be, shown before signing, and grants nothing: the agent asks for it, the person signs the request, and the portal says when the first request isn't what was picked. A lost enrollment reply is given again only to the same key. A person can remove an agent they admitted, which ends its session, what they signed for it and its waiting requests, and closes its connection | Enforced in model tests and against a real service, with the agent's `connect` and MCP server as their own processes and a software passkey, each control against its vulnerable build. The page was driven in Chromium with a virtual authenticator, once and by hand ([report](gateway/reports/gateway-66-people-and-agents.md)) |
| Private networks only (D36(8), step 63): the agent listener and the portal close a connection from outside private networks and Tailscale's range before its TLS handshake; a configured network adds only itself | Enforced against a real service in its own network namespace, connecting from public, Tailscale and VPN addresses, with its vulnerable build ([report](gateway/reports/gateway-63-private-networks.md)) |
| Both network listeners confined (D33-C6, D33-C7, step 65): the portal's web server and the agents' listener each run in a sandbox with no network, gateway files or operator socket. One that is taken over can't act as the operator, name a person or an agent, or make, change or repeat an agent's request; one that can't start stays off, with no fallback, and `check` fails; one that ends comes back on the same port with portal sessions kept | Enforced with an attacker's program run in each listener's place inside the real sandbox, with six vulnerable builds; ran under systemd on an Ubuntu 26.04 VM, through a kill and a reboot ([report](gateway/reports/gateway-65-confined-listeners.md)) |
| Snapshot and restore with a fence (D35-C3, step 57): a snapshot copies the database and document store together under the broker's lock, with the certificate and (lab only) the Locker key, each file hashed; a restore needs the service stopped, refuses a changed, extra, unsafe or newer snapshot, keeps the replaced state aside, ends every grant and everything waiting from before (`restored`), and carries forward devices, sessions, shares and credentials revoked since; without the replaced state it must be told so, and the portal asks each person to check their devices | Enforced in model and process tests against a real service, with `purser-admin snapshot` and `restore` as their own processes, each control against its vulnerable build ([report](gateway/reports/gateway-57-snapshot-restore.md)); a `tpm` snapshot was not restored on real TPM hardware |
| Upgrades (D35-C4, step 58): `purser-admin upgrade` installs only an annotated, listed, forward release onto a clean checkout, after a passing check and a snapshot; a release that won't start or fails its check puts the previous code back, and one that moved the schema leaves the service stopped with the restore printed, never run | Enforced in process tests against real services started from a throwaway repository's tags by a stand-in `systemctl`, each control against its vulnerable build ([report](gateway/reports/gateway-58-upgrade.md)); not run under real systemd, and no release tag exists yet |
| The Locker (D30): encrypted credential versions; revocation and locked startup without changed authority; owner-only file keys; old-version HTTP and SMTP reply redaction | Enforced against synthetic providers and disposable service state; actual Windows TPM round trip from WSL ([step 34](gateway/reports/gateway-34-locker.md)). Pre-upgrade backups retain plaintext |
| The Linux TPM Locker (D35-C5, step 59; D35-C6, step 60): `linux-tpm` seals the Locker's data key through `systemd-creds` with the TPM required, no PCR binding and its own name; on systemd 256+ as a user credential (host key and TPM together); every credential's key type must include the TPM; without a TPM, with another machine's TPM, another credential's name, a host-key-only credential, a failing tool or another backend's Locker it stays locked, never falling back | Enforced in model and process tests with a stand-in `systemd-creds` simulating systemd 255 and 259 and a TPM per machine, each control against its vulnerable build ([59](gateway/reports/gateway-59-linux-tpm.md), [60](gateway/reports/gateway-60-linux-tpm-systemd-256.md)); sealed and opened with the real `systemd-creds` 259 and a Hyper-V virtual TPM on Ubuntu 26.04 |
| Versioned migrations (step 33): state from steps 24, 27 and 32, written by their own code, opens under today's gateway with a copy saved first; nothing old is lost or revived (handles work, revocations hold, spent budgets stay spent, the old send replays without acting); a failed migration changes nothing; state from a newer gateway is refused | Enforced against saved databases ([report](gateway/reports/gateway-33-migrations.md)) |
| Review fixes (step 40, W01): a root display names the documents a grant may change; two named accounts at one origin deny (D30-C2); account health decrypts under the lock and one failing check never ends the loop; a changed startup mail file is reported and never applied; MCP retry lookups consult only an initial handle that could have acted | Enforced against synthetic providers and the in-process service check, each with its own broken build ([step 40](gateway/reports/gateway-40-review-fixes.md)) |

### The whole, in real use

| Claim | Evidence |
|---|---|
| A real orchestrated workload: an untrusted orchestrator (Bosun) runs model agents on two machines; neither agent holds the model key; the person approves the out-of-grant email with Touch ID; one delivery through a real provider | Ran for real (2026-10-16); Bosun's tests check it against the real gateway ([Bosun report](Orchestrator/reports/agents.md)) |
| From a fresh install to one report and its email (D35(7), D34-C1): `install.sh` and `init`, a first passkey made on a phone in the portal, an agent connected from the portal, signed setup, an `upgrade`, a snapshot and restore through the fence, and the `linux-tpm` Locker on a virtual TPM | Ran for real on a fresh Ubuntu 26.04 Hyper-V VM (2026-12-05), every approval on Matt's iPhone, with a hermetic mailbox and then iCloud and Gemini ([slice 12, VM results](Orchestrator/reports/slice-12.md#vm-results-2026-12-05)) |
| Broader operator/app/session model, trusted input and compatibility | Specified only beyond the concrete gateway/session/device mechanisms evidenced above |

### How the evidence was checked

- Each protection has a deliberately broken build, and every attack gets through on it.
- The original prototype planted 27 bugs, all caught (one only after a second protection was also removed). Later steps report their own baseline, controls and planted-bug results; see the dated reports linked above. This is not a current cumulative total.
- An outside model attacked for two rounds without reaching any goal ([red-team report](gateway/reports/redteam-1.md)). Its attacks are kept as regression tests.

## 8. Known limits

- **Locker recovery and copies (D30).** Credentials now use AES-256-GCM envelope encryption, with a Windows user-scoped non-exportable TPM wrapper for services and an explicit file backend for labs ([step 34](gateway/reports/gateway-34-locker.md)). Losing the TPM/user/path binding locks credential effects. Pre-upgrade backups and source configuration files can still contain plaintext; their retirement is the operator's responsibility. Running process memory is not protected by encryption at rest.

- **In-scope misuse.** Authority can be misused within its scope (D9).
- **Retained copies.** A task that read private data can keep a copy. Current grants don't control what happens to it later (G12). The private-task compartment that would is research ([note 28](docs/proposals/28-retained-output-restrictions.md)).
- **A replaced trusted base** removes the consent guarantees (D11, G8).
- **Remote work.** Stopping a task locally doesn't stop work already sent elsewhere ([note 50](archive/proposals/50-local-authority-and-remote-work.md)).
- **Crash safety costs availability.** An interrupted send holds its allowance until the receiver answers. For mail, only a copy found in the sending account answers; a provider that drops the evidence copy, or files it out of the configured folder, leaves the send uncertain. A mail stopped by a revocation during its upload (step 62) was never submitted, but is recorded `uncertain` too and holds its allowance.
- **Mail evidence shows acceptance, not delivery.** The copy proves the provider took the message and relayed it to the sender's own mailbox. It says nothing about the other recipients' servers. Each send also leaves a copy in the sender's inbox.
- **The broker is the largest trusted component.** Tool rendering can now run outside it, untrusted and checked by read-back ([report](gateway/reports/gateway-5-adapters.md)), but each tool's rules and checker stay trusted. A tool whose output can't be fully checked needs another argument.
- **Interim person accounts.** Before configured cutover, operator additions stay marked interim. After cutover, additions/rotations wait for the owner's signature; existing accounts require explicit adoption. Operator revocation remains an immediate audited stop. Old unbound pending approvals require fresh account-bound approval. Account-aware clients use `hello` features; the database schema is a storage contract.
- **Root-grant rollout.** Unconfigured services remain explicitly interim. Configured caps cut over to person-signed roots; the operator may stop but cannot issue/invite new roots after that cutover, and there is no bootstrap grant: a person signs their own root and admits clients with zero-operation invitations (D28-C2). Existing grants retain expiry/revocation rules. Read/write quotas and separate per-operation pools are not implemented; the shared external-effect pool is bounded by every requested external kind's cap.
- **Ownership and envelopes.** Since step 41 (D31) a signed root reaches only documents its person owns or was shared; since step 42 (D31(4)) only recipients and endpoints its person's envelope covers, rechecked at every use. Envelopes are operator configuration in `service.json`, changed with `purser-admin envelope change` since step 61; a person has no way to see or propose theirs, and removing the caps leaves signed roots unable to reach anyone. Roots from interim operator issuance, and roots signed before steps 41 and 42 (at most 7 days), keep the earlier rules until they end. Ownership transfer is deferred (note 47). The helper page's share controls were not run in a browser here.
- **A startup mail file is not a rotation.** After the first start, `--smtp-config` credentials and server settings are not applied; a difference is reported in status (`legacy_mail_ignored`) and the journal. Change them with `purser-admin account rotate service/legacy-mail`, or import an owner account.
- **Client state continuity.** MCP access state keeps private handles and retry bindings; retain it and its lock with the identity. Known earlier effects can be found under old authority, but missing local intent from the stateless frontend or lost enrollment replies cannot be silently reconstructed. Stop older clients and inspect outstanding work before moving them. Native Windows state-locking/fsync behavior and a packaged setup UI are not demonstrated; the verified runtime is WSL. Bosun has not adopted this SDK flow.
- **The portal (D33).** Since step 47 a person can read their own state from a phone over HTTPS, signed in with a passkey bound to the portal's origin; since step 50 they decide and act there too, each time with a fresh passkey signature. Creating shares and starting "add a device" from the phone aren't there yet. Since step 48 a phone is added with a QR code from the device helper and confirmed there; discoverable credentials are requested but can't be verified without attestation. Since step 49 a subscribed device is told when something waits; Apple and Google learn when, not what. Notices are only as timely as the polling interval (5 s) and stop while the service is down. The page's code comes from the gateway, so a compromised gateway could show one text and ask for a signature on another (accepted in D33, within G8). Passkey signature counters aren't checked.
- **Deployment (D35).** Since step 54 `purser-admin init` writes a new service's first configuration; since step 55 `person add` enrolls a person's first device in the portal on the operator's yes to its fingerprint, and the portal adds the next; since step 56 a person connects an agent from the portal, and since step 66 picks its first access there and can remove it; since step 66 `person add` also sets the new person's limits and prints the message for them; since step 57 `snapshot` and `restore` roll a service back behind a fence (a `tpm` snapshot only on its own machine and state path; restoring ends every grant, so agents ask again); since step 58 `upgrade` moves a service to an annotated release tag listed in `RELEASES.md` (Matt makes and pushes the tags; tags aren't signed), and since step 59 plain Linux with a TPM has the `linux-tpm` Locker (TPM required, through `systemd-creds`; since step 60 also on systemd 256+, as a user credential with the host key added; a Locker sealed on 255 and carried to 256+ by a distribution upgrade stays locked until rewrapped, W04). Changing an existing service's settings is by hand, then `check`, except a person's envelope: since step 61 `purser-admin envelope change` saves and applies it on the running service, refusing a `service.json` edited by hand since start, and since Bosun slice 13 `python3 -m bosun.signed model` moves a signed coordinator to another model through a renewal the person approves (W12(a)). Not yet run on the VM.
- **Private networks only (D36(8)).** The source check backs up a firewall: a port forwarder or proxy on the private network hides the real source, and `100.64.0.0/10` is shared address space, not Tailscale's alone.
- **The two listeners (step 65).** Someone who takes one over still sees what passes through it and can answer falsely: for the portal, what signed-in people open and the text they sign; for agents, requests and replies, including new credentials and one-time codes, since replies aren't signed. Either could swap a key at enrollment if fingerprints aren't compared, and keep its certificate's key. The gateway still parses agents' frames and portal bodies itself. The sandboxes share the kernel and have no memory or processor limit, and Ubuntu 24.04's AppArmor rule is untried under the service.
- **The prototype** serializes all checks and commits under one lock and is untested against power loss. Its admission limits (step 43) bound what one client can hold open, not how fast it asks. A stranger's connection lasts 10 seconds and gives way when the gateway is full (step 62), but a flood fast enough to displace an agent in the moments before it signs in would still delay it, and the portal has its own connection cap and per-operation timeouts, not this rule. A mail is uploaded without the lock; an HTTP request (at most 1 MB) is still written under it, bounded by the HTTP timeout. Its mail provider is SMTP (tried with iCloud), and a person's interface is a minimal device page.
- **An allowed raw request can still do anything its body asks.** A raw HTTP endpoint grant bounds the method and path, not what an allowed POST body causes. Since step 44, typed operations bound the fields for Stripe invoice items and Gemini calls, and signed roots must use them for those endpoints. GitHub issues, comments and pull requests are typed too (step 45). Every other API is raw only, and typed operations aren't approvable yet. A raw Gemini endpoint, possible only under operator-issued roots, can still carry Google's web tools; typed calls can't (step 62), and refuse any part Google adds until Purser's list names it.
- **Model calls disclose what they carry.** Holding the key at the gateway doesn't keep documents from the model provider. A task's setup should make that destination explicit.
- **The journal keeps everything.** Since step 43 it is indexed rather than held in memory, but no entry is ever deleted, so it grows on disk without bound. Retention is owner-only (D4) and undecided (note 26). Entries before step 43 carry no time.
- **Mapped files.** Agents can add files only under a signed grant's one folder (D32-C5), and can't rename or delete any. A name whose file was deleted outside Purser can't be used again. The count limits files, not their total size. A file's permissions, ownership on disk and extended attributes are not part of a version; only its bytes are. Another program may read or change a mapped file at any time; Purser records an outside edit when it next touches the file, not as it happens. Moving the mapped root, or a crash during `mount add`, may leave a mount the operator must inspect; there is no unmount yet.
- **Read budgets count reads.** A `max_reads` counts reads, not bytes or distinct documents, and mail attachments are governed by the send budget instead. Grants without one read without limit.
- **Migrations add, never reshape.** Migrations 1–14 preserve authority while adding versioned state. The explicit exception is migration 3 retiring plaintext credential bytes after encryption; old plaintext backups still need operator handling. A future authority reshape needs its own reversible procedure.
- **Power loss.** The file store now syncs each version before it's recorded (step 23), but that is argued from the order of calls, and is only as good as the disk's write cache. No power was cut.
- **Model agents can still be steered by what they read.** A planted instruction in a document can change what an agent writes. Purser bounds what the agent can do (no tool or grant could act on the instruction, and the person sees the exact email), not what it says.
- **Readers.** The reader cards were piloted only with AI models ([review 60](docs/reviews/60-reader-cards-ai-pilot-2026-10-15.md)). No person has answered them yet.

## 9. Open questions

| Question | Where |
|---|---|
| Identity for agents running on other machines | Key-bound sessions built and tested ([report](gateway/reports/gateway-2-remote.md)). TLS 1.3 with a pinned certificate, session keys kept across restarts, and invitations: a delegator gets a single-use code, and the agent enrolls with its own key ([report](gateway/reports/gateway-12-invitations.md)). Still open: attesting what code the remote agent runs |
| Remaining MCP/client integration | The MCP server ran with Claude Code (D29, step 29; §7). Request/status/adopt onboarding is implemented in step 39; recoverable initial provisioning (X02), Bosun adoption (W05), MCP resources and prompts remain open |
| Hardware that shows what it signs (trusted display, note 30): a passkey proves the person was there, not what they saw; how a person learns that a recovery has started when their devices are offline; certificate issuance and renewal | Reports for [step 8](gateway/reports/gateway-8-display-keys-tls.md), [step 9](gateway/reports/gateway-9-passkey.md), and [step 10](gateway/reports/gateway-10-devices-recovery.md) |
| Whether the private-task compartment belongs in the first product | D9, note 28 |
| A person answering the reader cards | Note 44 |
| Per-person recipient/endpoint envelope with exact-domain patterns (D31(4)) | Implemented in [step 42](gateway/reports/gateway-42-envelopes.md); live configuration remains W06 |
| An outside human security review | Note 59 |

Deferred until pulled back in: storage pressure, compatibility, trusted input, program identity, selective undo, ownership handoff, multiple operators, session resume, private-output UI, and the name. Updates and backup were pulled back in by [D35](docs/decisions.md#d35): snapshot and restore with a fence (D35(5), step 57) and `purser-admin upgrade` (D35(6), step 58); Locker key rewrapping and recovery stay open under W04. These are notes 24–27, 30, 35, 36, 47, and 52–55.

## 10. Decisions

All are logged with dates in [note 07](docs/decisions.md). These are decision summaries, not implementation status. Accepted clarifications [D30-C1](docs/decisions.md#d30-c1), [D28-C1](docs/decisions.md#d28-c1), [D28-D30-C1](docs/decisions.md#d28-d30-c1), [D28-C2](docs/decisions.md#d28-c2), [D30-C2](docs/decisions.md#d30-c2), [D31](docs/decisions.md#d31), [D31-C1](docs/decisions.md#d31-c1), [D32-C1](docs/decisions.md#d32-c1), [D32-C2](docs/decisions.md#d32-c2), [D32-C3](docs/decisions.md#d32-c3), [D33-C1](docs/decisions.md#d33-c1)–[D33-C4](docs/decisions.md#d33-c4) and [D35-C1](docs/decisions.md#d35-c1) record legacy compatibility, configured cutover, immediate audited emergency revocation, signed-mode admission without a bootstrap grant, that two named accounts are ambiguous, document ownership with owner-signed shares, envelopes rechecked at every use with none meaning nothing, step 43's journal time, read budgets and admission limits, step 44's typed operations and spend pools, step 45's connector choices, the portal's per-step choices for steps 48–51, and a Linux TPM Locker before the golden path. Current work and evidence are in [STATUS.md](STATUS.md).

| | Decision |
|---|---|
| D1 | Build an authority layer on an existing OS first |
| D2 | First claim: the narrowed service claim |
| D3 | Capabilities, rechecked where the effect happens |
| D4 | Operators approve only inside the owner's envelope |
| D5 | Narrow versus broad by route and reach; fresh authentication for broad grants |
| D6 | Lifetime set at creation; recurring work has a finite period |
| D7 | Elapsed time; an uncertain clock pauses work |
| D8 | Recovery recorded through the system; copied material can be used outside it |
| D9 | First version promises current-access privacy only |
| D10 | A delegated assistant runs separately from its host app's permissions |
| D11 | Guarantees assume an unmodified trusted base |
| D12 | One way of deciding authority; rollback never revives |
| D13 | Lean toward an agent gateway |
| D14 | Budget per message; optional recipient cap |
| D15 | Mail addresses compared in one lowercased form |
| D16 | The agent gateway is named Purser |
| D17 | The repository is organized gateway-first; the design notes are background |
| D18 | Only the delegating person approves; parent agents delegate instead |
| D19 | Approvals: within the approver's authority (since D19-C1, their own limits under a root they signed), paid by the approver, 5-minute lapse, both grants live |
| D20 | Person-managed devices; later enrollment through signed device action or cancellable 72-hour recovery |
| D21 | Names the orchestration service Bosun; the original naming decision did not choose its architecture (current implementation is described in §6) |
| D22 | Bosun's first implementation target is a remote report workflow: split inputs, assemble, approve, and deliver |
| D23 | Amends D19: an approved effect also counts against the requester's own pools; the approver still pays |
| D24 | Reconciliation resends an uncertain effect only while all the authority it needed is live; otherwise it stays uncertain |
| D25 | A holder may see its own lineage, read-only: grants below it and effects decided under it |
| D26 | Mail gets a receipt and an evidence contract: the provider's copy to the sending account, read back in full, settles an uncertain send; absence settles nothing; never resent |
| D27 | An agent-side Python SDK with required caller-supplied operation IDs; an expense filer as its second client; Bosun keeps its own client for now |
| D28 | Standing service and owner-only operator socket; observe/stop pane; interim operator roots until person-signed grants and notifications in phase 4 |
| D29 | An MCP frontend on the SDK (content-derived IDs, minimal stdio); Stripe test mode for the expense filer; idempotency windows on HTTP credentials |
| D30 | Envelope-encrypted Locker, TPM/file wrapping, versioned/revocable credentials; owner-bound person accounts and policy/budget-bound service accounts; named grants, account-bound effects and approvals, CLI management and readonly health views |
| D31 | Documents have owners; signed roots reach only owned or shared documents; owner-signed, revocable shares with explicit re-share permission, never wider; per-person recipient/endpoint envelope with exact-domain patterns (public providers only when named) |
| D32 | Build order before the real-hardware test session: the D31(4) envelope, hardening (journal, admission limits, read budgets), typed HTTP operations, then local-files and Git connectors |
| D33 | The Purser portal: an HTTPS person view over Tailscale, phone enrollment by QR, Web Push notices, decisions on the phone, the operator pane beside it (C1–C4) |
| D34 | The golden path: one person, one Bosun report, one external effect; signed setup and renewal, typed Gemini, `bosun golden` |
| D35 | Deployment: `purser-admin init`, first-person onboarding in the portal, signed mode from the start, snapshot and restore with a fence, `upgrade`; the golden path starts from a fresh install on a VM (D35(7)); a Linux TPM Locker before it (D35-C1) |
| D36 | Simple setup and access for end users: one setup command that makes listed system changes on one yes, three questions, the first phone; then guided agent connection, one generic connector, removing one's own agent; private networks only |

The earlier decisions (the collapse rule and its exceptions, owner-only actions, leases and requests, group A, held leases, sessions, the app model, the agent never-list, ratification, and S1–S7) are summarized in sections 2–5. Batch A's foundation proposals are accepted ([note 57](docs/design/57-decision-sheet.md)).

## 11. Where to read more

| Topic | Notes |
|---|---|
| Why this design, and roles | [01](docs/design/01-premise.md), [02](docs/design/02-principals.md), [03](docs/design/03-authority-and-declaration.md) |
| Leases, requests, reversibility | [04](docs/design/04-requests-leases-reversibility.md) |
| Agents, provenance, services | [05](docs/design/05-agents-and-provenance.md) |
| Threat model | [13](docs/design/13-threat-model.md) |
| Evaluator and service protocol | [18](archive/proposals/18-policy-evaluation-contract.md), [19](archive/proposals/19-capabilities-and-service-commits.md) |
| Crashes and uncertain effects | [40](archive/proposals/40-crash-and-consumption-contract.md) |
| Request interpretation | [49](archive/proposals/49-normalization-and-request-substitution.md) |
| Test plan and results | [58](docs/design/58-test-plan.md), [59](docs/design/59-service-experiment-results.md) |
| The prototype | [`gateway/README.md`](gateway/README.md), [`protocol.md`](gateway/protocol.md), and the phase reports |
