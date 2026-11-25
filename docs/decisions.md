# 07. Decision log, open questions, risks

This file records Matt's choices, not their implementation status. Use
[the current register](../STATUS.md) for implementation, review, hardware,
deployment and outstanding work. Original decisions and dates are retained;
later changes append an amendment identifying what it supersedes. Clarification
IDs below identify existing accepted choices; they add no new policy.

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
| 2026-10-04 | D1: build an agent authority layer on an existing OS first; a full OS remains the long-term ambition. | Matt |
| 2026-10-04 | D2: the first claim is note 37's narrowed service claim; privacy, recovery, time, and compatibility claims are separate. | Matt |
| 2026-10-04 | D3: software authority is enforced with capabilities, rechecked at the effect boundary. | Matt |
| 2026-10-04 | D4: operators approve only inside an owner-signed envelope; changing approval power is owner-only. | Matt |
| 2026-10-04 | D5: narrow versus broad is decided by grant route and reach; a new or widened broad grant needs fresh authentication bound to that grant. | Matt |
| 2026-10-04 | D6: scope and lifetime are separate; surviving logout is set at creation; recurring work has a finite overall period. | Matt |
| 2026-10-04 | D7: deadlines measure elapsed time including sleep and power-off; uncertain time pauses affected work. | Matt |
| 2026-10-04 | D8: amends the 2026-10-02 recovery decision. Recovery through the system is always recorded; copied recovery material can be used outside it, unrecorded. Default to immediate offline self-recovery; old grants never revive after a restore. | Matt |
| 2026-10-04 | D9: the first version promises current-access privacy only; the private-task compartment (note 28) is long-term research. | Matt |
| 2026-10-04 | D10: an assistant inside an app runs in a context separate from the app's other permissions wherever its scope is promised. | Matt |
| 2026-10-04 | D11: consent guarantees are limited to an unmodified trusted base (G8). | Matt |
| 2026-10-04 | D12: the declaration sets policy; protected runtime state is separate; rolling back a declaration never revives revoked grants or spent budgets. | Matt |
| 2026-10-04 | Batch A (note 57): thirteen foundation proposals accepted. | Matt |
| 2026-10-04 | Batch B (note 57): notes 19 (details), 31, 32, 34, 38, 39, 40, 46, 49, 50, 51 adopted as **Working spec**. | Matt |
| 2026-10-04 | Batch C (note 57): notes 06, 22 (details), 24, 25, 26, 27, 30, 35, 36, 47, 48, 52, 53, 54, 55 deferred. | Matt |
| 2026-10-15 | The prototype is written in Python; processes communicate only through a language-neutral wire protocol, so a later broker rewrite can reuse the attack suite (note 58). | Matt |
| 2026-10-15 | D13: lean toward an agent gateway, an authority layer between AI agents and the tools that act for them, as D1's first concrete workload (note 59). | Matt |
| 2026-10-15 | D14: a send budget counts messages, not recipients; a grant may cap recipients per message, and a delegate can only lower the cap. | Matt |
| 2026-10-15 | D15: mail addresses are compared and delivered in one canonical form, lowercased in full. | Matt |
| 2026-10-15 | Review 60's wording changes to note 44's reader cards are accepted: name the event that ends access, say what reopening from Recent does, show the paused-backup message, and say an uncertain send won't be repeated. | Matt |
| 2026-10-15 | D16: the agent gateway is named **Purser**. Remit and Reeve were set aside because existing agent tools use them; a full trademark screen is still needed before any public release. | Matt |
| 2026-10-15 | D17: the repository is organized gateway-first. The code is in `gateway/`, the Python package is `purser`, the specification is `SPEC.md`, and the numbered design notes move under `docs/` as background. | Matt |
| 2026-10-16 | D18: only a person who delegated (directly or through agents) can approve an effect outside an agent's grant. A parent agent never approves; to let a worker do something within its own scope, it delegates a narrow handle instead. | Matt |
| 2026-10-16 | D19: approval defaults confirmed. An approver can approve only what their own grant could do; the approver's budget pays; a request for approval lapses after 5 minutes of elapsed time; and both the approver's and the requester's grants must stay live through the send, so a stopped task can't use its approval. | Matt |
| 2026-10-16 | D20: a person who has lost their devices recovers through the operator **plus a waiting period** (72 hours of elapsed time). Any device the person still has can cancel it. The operator can enroll a person's key immediately only for that person's first key; every later key comes from a signed action on one of the person's devices, or from recovery. | Matt |
| 2026-10-16 | D21: the planned agent orchestration service is named **Bosun**, continuing Purser's nautical naming theme. This decides the name; the architecture and implementation remain open. | Matt |
| 2026-10-16 | D22: Bosun's first implementation target is a **remote report workflow**: split inputs, assemble a report, approve it, and deliver it. Architecture and implementation choices remain open. | Matt |
| 2026-10-16 | D23 (amends D19): an approved effect **also counts against the requester's own pools**. The approver still pays; the requester's limits now see the effect too, so separately approved requests can't exceed what the requester was allowed. A pool on both grants is charged once. Chosen with the gateway steps that followed review 63 and note 64. | Matt |
| 2026-10-17 | D24: reconciliation **resends an uncertain effect only while its authority is live**. Every grant that had to be live at the original handoff (the grant's whole chain, and for an approved effect the requester's too) must still be live, on a certain clock, at the moment of the resend. Otherwise nothing is resent: the effect stays uncertain and keeps its reservation, and only a status lookup or the operator settles it. Answers review 65's first finding. | Matt |
| 2026-10-17 | D25: **a holder may see its own lineage, read-only.** Through any handle it holds (even revoked or expired), a holder may see every grant derived below it: holder, bounds, remaining allowance, lifetime, and status. It may also see every effect decision made under it, including approved effects its descendants requested, with outcome and reservation. Never sibling lineages, never anything above it beyond the holder names its decisions already carry, and never handles or credentials. Answers Bosun slice 4's two requests (an inspector that can't describe worker-bound handles or enumerate effects). | Matt |
| 2026-10-19 | D26: **mail gets a receipt and an evidence contract**, the first typed connector (review 65's fourth step). The server's acceptance reply is journaled with the outcome (`mail_answer`) and shown by `status.get`. Because iCloud keeps no Sent copy of submitted mail, the gateway adds one Bcc to the sending account itself; an agent never chooses it, and an approval's text names it. The `Message-ID` carries a random part the gateway never reveals before handoff. To settle an uncertain send, the gateway looks for that copy over IMAP: a copy that matches what was sent, read back in full, settles it as accepted. Not finding it settles nothing: the send stays uncertain and keeps its reservation. Mail is never resent. IMAP is optional configuration, with the same app-specific password. | Matt |
| 2026-10-19 | D27: **a small Python SDK for the agent side**, `purser_client` in `gateway/sdk/`, review 65's step after the mail connector. It depends only on `cryptography`, never imports `purser`, and speaks only the wire protocol. It covers enrollment, pinned TLS with signed sessions, features, authority (describe, derive, revoke, tree, effects), documents, effects (mail, HTTP, plain sends), approval requests and status. Person operations stay with the device helper. Effect outcomes are typed values (`uncertain` included), refusals are typed errors, and a lost reply carries its operation ID. **Operation IDs are required from the caller** on every effect and write; the SDK never makes a fresh one, and a helper builds stable IDs from the caller's names. **The second client is an expense filer**: one agent filing through HTTP to an idempotent lab API, deriving for a sub-step, and asking approval for a mail, killed and rerun at each step. The lab's remote client and the device's agent CLI move onto the SDK. **Bosun keeps its own client for now**; moving it is a later slice. | Matt |
| 2026-10-19 | D28: **Purser runs as a service** (note 66). (1) It starts under **systemd in WSL**: Matt enables systemd in `/etc/wsl.conf`, and a user unit runs the gateway. (2) A running service is controlled through an **owner-only operator socket** with operator operations only; test-only operations (pause points, clock changes, peer attachment, unfiltered journal) are refused and journaled, and local agents connect with signed sessions. (3) The **operator pane** listens on 127.0.0.1 with a login token; the person's pane stays on their device. (4) From the browser the operator may only **stop or observe**: settle now, open pairing, emergency stop (typed confirmation), revoke a session; credentials, recovery, documents and restarts stay in the CLI. (5) **Root grants are person-signed:** any enrolled client may ask; one request is capped (at most 7 days, per-kind budget caps in the service config, recipients and endpoints listed exactly); renewal is a fresh approval; `issue_root` is refused in service mode except one bootstrap grant at first-device pairing that can only approve requests. (6) The person learns something is waiting through a **macOS notification** from the Mac helper; a recovery is flagged loudly whenever the helper next runs. (7) The first standing use case is **Bosun's weekly report**, then the expense filer against a real API Matt chooses. | Matt |
| 2026-10-19 | D29: **an MCP frontend and a real API.** (1) An MCP server on the SDK is one enrolled Purser agent with its own key, exposing tools (documents, mail, HTTP, approvals, its own authority, outcomes); the model never sees handles or keys. Its operation IDs are **derived from content**: a hash of the exact request and a task name, so a retried identical call never repeats, with an optional `repeat` field for a deliberate second effect. It's **minimal stdio JSON-RPC with no new dependency**, tested against the MCP spec and with Claude Code as the real client. (2) The expense filer goes to **Stripe in test mode**; Matt creates the account and types the test key into `purser-admin`. (3) HTTP credentials get a per-credential **idempotency window** (24 hours for Stripe): past it, reconciliation never resends and the effect stays uncertain. | Matt |
| 2026-10-19 | D30: **the Locker and the account registry.** (1) Credentials live in the **Locker**, encrypted at rest with envelope encryption: a data key wrapped by a non-exportable **TPM** key on Matt's PC, unwrapped by a small Windows helper at service start; a file backend for tests and the lab; the backend is replaceable. Versioned (a rotated credential keeps its old version only to redact in-flight answers), revocable, health per account, decrypted only at use, never journaled or shown. (2) **Accounts** are named `owner/label`. **Person accounts** (`matt/stripe-test`) are usable only under grants rooted in their owner, and only when a grant names them. **Service accounts** (`service/gemini`) belong to the service, each with an operator-set **policy**: who may use it (everyone or listed people), for which operations and endpoints, and a shared budget. People manage their own accounts; the operator manages service accounts and policies through the CLI only; every change is journaled. A grant may name a service account only if its policy covers the grant's person, and derived grants only narrow. (3) **When a request names no account:** the grant's single named account for that origin, else a service account whose policy covers this person and request, else deny, with the same answer as anything out of scope. (4) `icloud.json` is imported into the Locker as `matt/icloud-mail`, then Matt deletes it. Order: schema migrations (step 33), then the Locker (step 34, starting with proof that the TPM helper works from WSL), then the account registry (step 35), then D28 phase 4, whose person-signed grants name accounts. | Matt |
| 2026-10-20 | <a id="d30-c1"></a>**D30-C1 — D30 compatibility clarification:** migrated legacy accounts use the maximum SQLite pool limit, **9223372036854775807**, adjustable by the operator; new service accounts require an explicit finite budget. Existing ownerless `--smtp-config` remains a marked legacy service mail account until owner-named import, preserving existing clients until that explicit transition. | Matt (direct answers in the steps 34–35 implementation chat) |
| 2026-10-20 | <a id="d28-c1"></a>**D28-C1 — D28 rollout clarification:** explicitly configuring root-request caps in `service.json` enables signed-root mode and disables operator `root.issue`/`root.invite`. Existing grants retain their expiry/revocation rules. Until caps are configured, the service stays clearly marked as interim. | Matt (direct answer in the step 36 implementation chat) |
| 2026-10-20 | <a id="d28-d30-c1"></a>**D28-D30-C1 — D28/D30 account-management boundary:** after signed-mode cutover, operator person-account add/import/rotate commands prepare a request for the owner's signature. Operator revocation remains an immediate, explicitly audited emergency stop; owners may also sign revocation on their own devices. | Matt (direct answer in the step 37 implementation chat) |
| 2026-10-22 | <a id="d28-c2"></a>**D28-C2 — amends D28(5), bootstrap:** after signed-mode cutover there is **no operator bootstrap grant**. A paired person signs their own finite root (a self-request, `purser_person.py request-root`) and admits a new client with a **zero-operation invitation** under that root's `derive`; the client then requests its real scope for the person's signature. Supersedes D28(5)'s "except one bootstrap grant at first-device pairing". | Matt (answer to review F1, 2026-10-22) |
| 2026-10-22 | <a id="d30-c2"></a>**D30-C2 — D30(3) clarification:** "the grant's single named account" means exactly one. When a grant names **more than one** account matching the request's kind and origin and the request names none, the request is **denied** (`out_of_scope`), never resolved to a service account. Naming one explicitly still works. | Matt (answer to review F4, 2026-10-22) |
| 2026-10-22 | <a id="d31"></a>D31: **documents have owners; people grant only what they own or were shared** (review F2). (1) Every object has an **owner**, a person, named when it's created; existing objects are assigned to **matt** by an explicit, audited operator step, and an owned object is never reassigned by that step. (2) A person-signed root may cover only objects its person **owns** or holds a **live share** of, at the needed level; an unknown object and one not owned get the same answer. (3) A **share** is an owner-signed action naming a person, an object and a level, **read** or **read and write**. Re-sharing needs an explicit **re-share permission** on the share, and a re-share can only be narrower. Shares are revocable; revoking one ends every share, root and delegate that relies on it, which is checked again at commit; held effects stay held. A root keeps the exact share it was issued under: a later new share never revives it. (4) Recipients and HTTP endpoints get a **per-person envelope** in the root-request caps. Recipient **domain patterns** (`@example.com`) are allowed only where the envelope and the grant allow them, and match exactly that domain, never subdomains; delegation narrows a domain to addresses, never widens an address to a domain. Shared public mail providers (gmail.com, icloud.com, outlook.com and similar) are refused as domain patterns unless the envelope names that domain explicitly. (5) Ownership transfer between people stays deferred (note 47). | Matt (answers to the F2 design, 2026-10-22) |
| 2026-11-13 | <a id="d31-c1"></a>**D31-C1 — D31(4) clarification:** (1) a person's envelope is **rechecked at every use** of a root signed under it (admission, commit, before handoff and in approval coverage), so tightening an envelope takes effect on live roots at once; (2) a person with **no envelope configured** may name **no** recipients or endpoints in a signed root (fail closed). | Matt (answers in the step 42 implementation chat) |
| 2026-11-13 | <a id="d32"></a>D32: **build order before the real-hardware test session:** (1) the D31(4) envelope; (2) hardening: an indexed, timestamped journal, admission limits and per-grant read budgets; (3) typed HTTP operations; (4) local-files and Git connectors. Each step's design choices beyond what is decided are still proposed to Matt before they are built. | Matt (answer in the step 42 implementation chat) |
| 2026-11-13 | <a id="d32-c1"></a>**D32-C1 — hardening choices (step 43):** (1) each new journal entry records **both** the gateway's elapsed-time reading (with its certainty) and wall-clock UTC, labelled as the host's observation; authority decisions keep using elapsed time only. (2) Grants may carry an optional **`max_reads`**, shared down the delegation tree like send budgets and only narrowing; absent means unlimited. (3) **Admission limits** in `service.json`, defaulting to 16 connections per peer and 256 in total, 10 pending approval requests per grant lineage, 5 pending root requests per client, and delegation depth 8. | Matt (answers in the step 42 implementation chat) |
| 2026-11-13 | <a id="d32-c2"></a>**D32-C2 — typed HTTP operations (step 44):** (1) each typed operation is a **reviewed definition in the repository** (its fields, how the gateway builds the request, how the reply settles), added by a code change with tests, never by configuration. (2) A person-signed root may **not** grant raw `http` to an endpoint a typed operation covers; it must grant the typed operation with its limits. Interim operator roots keep raw access until they end. (3) Typed operations may carry **per-currency spend pools** in minor units, shared down the delegation tree, reserved at commit and settled like sends; uncertain calls keep their reservation. (4) The first operations are **Stripe invoice-item creation** and **Gemini `generateContent`**. | Matt (answers in the step 43 implementation chat) |
| 2026-11-13 | <a id="d32-c3"></a>**D32-C3 — connectors (step 45):** (1) **Local files:** an operator maps a real directory; every regular file under it becomes a document named `mount:relative/path`. Symlinks, hidden files, devices and anything escaping the root are refused, and agents can't create new files in this step. (2) A write **replaces the real file in place, atomically, only if it still has the exact content the agent last read**, and the previous content is kept as a version in Purser's store so it can be restored, with the usual attribution. (3) **Git:** GitHub **typed operations** on step 44's framework (create an issue, comment on an issue or pull request, open a pull request from an existing branch), with limits naming repositories; no pushing code in this step. | Matt (answers in the step 44 implementation chat) |
| 2026-11-24 | <a id="d33"></a>D33: **the Purser portal: a phone-reachable web page for people, with notifications.** (1) The gateway serves the **person view** (pending approvals, grants, accounts, shares, devices, stop-my-authority) over HTTPS at a real host name, reachable from a phone and installable as a home-screen web app. Matt accepts that the page code which shows what a person signs then comes from the gateway, within the trusted base (G8); the device helper stays the stronger path, and enrollment shows the new device's key fingerprint on an already-enrolled device. (2) The phone reaches the gateway over **Tailscale** (MagicDNS and a `tailscale cert` certificate); Matt makes the network changes himself. (3) **Web Push** tells a device something is waiting, with a generic payload and nothing decided by the notification; the Mac notice (D28(6)) stays. (4) **Operator actions stay localhost-only** under D28(4): the portal shows an operator tab only when opened through the local operator link, and a remote session gets the person view only. (5) Each device enrolls a **new passkey bound to the portal origin**, alongside its existing ones; a phone is added by the D20 add-device action signed on an enrolled device. Design choices beyond these are proposed to Matt before each step is built (as D32). | Matt (accepted P1–P5 recommendations in chat, 2026-11-24) |
| 2026-11-24 | <a id="d33-c1"></a>**D33-C1 — step 48, adding a phone on the portal:** (1) adding starts from an enrolled device with the signed `pair` action, which now also shows a QR code holding `https://<portal>/#enroll=<code>` (the code in the fragment); starting from the portal waits for step 50. (2) A window a person's own device opens lasts **10 minutes**, is single use and closes after 5 wrong codes. (3) A phone enrolled through such a window stays **pending** until the person signs a `confirm_device` action on an enrolled device that shows the phone's key fingerprint; a pending device signs nothing and is discarded if not confirmed within the window or at restart. Windows the operator opens (a first key, or a recovery past its wait) enroll directly, as D20 already allows. (4) The gateway checks the passkey creation (`webauthn.create`, challenge, origin, relying party, user present and verified, ES256, matching credential ID), with no attestation, and requires a discoverable credential. (5) The phone may suggest a label of up to 40 plain characters, shown as untrusted. (6) No schema migration. (7) The helper draws the QR code with its own small encoder, no new dependency; tests decode it with `zbarimg`. | Matt (accepted the step 48 recommendations in chat, 2026-11-24) |
| 2026-11-24 | <a id="d33-c2"></a>**D33-C2 — step 49, Web Push notices:** (1) a notice is one of two fixed texts ("something is waiting", "a recovery is waiting"), encrypted (RFC 8291) and padded to one length; never names, operations, amounts or counts. (2) Triggers: a new approval, root request or account change addressed to the person, and a recovery started for them, repeated every 6 hours while it waits. (3) At most one "waiting" notice per device every 2 minutes, never twice for the same items; recovery notices bypass that but repeat at most every 6 hours. (4) Migration 13 adds one subscription per device; the VAPID signing key is generated once and kept in the Locker. (5) Pushes go only over HTTPS to known push-service hosts (Apple, Google, Mozilla, Microsoft), never to an address and never following a redirect; only a lab adds hosts, in `service.json`. (6) A subscription ends with its device (revoked, retired or discarded), on a 404 or 410, or when switched off. (7) Failures retry three times with backoff and never affect authority; sends are counted in `status`, not journaled one by one; subscribing and unsubscribing are journaled. (8) The VAPID contact is the portal origin. (9) A service worker at `/sw.js`, allowed by `worker-src 'self'`, holds no token. (10) Mac notices stay. | Matt (accepted the step 49 recommendations in chat, 2026-11-24) |
| 2026-11-24 | <a id="d33-c3"></a>**D33-C3 — step 50, deciding and acting from the phone:** (1) every decision or action needs a fresh user-verified passkey signature; a session alone never decides. (2) Only the session's own device signs within it. (3) The page shows the gateway's full text, never shortened, keeps Approve disabled until it has been scrolled to the end, and refuses to sign if the hash of the text it displayed differs from the gateway's. (4) In this step: approve or decline approvals, root requests and account changes; revoke a root grant, a device or a share; cancel a recovery; confirm a pending device. Creating shares and starting "add a device" from the phone come later. (5) "Stop everything of mine" is one new signed action, `revoke_all_roots`, whose text lists exactly the roots it revokes, and only those. (6) Removing the device in use is allowed and signs it out; removing the last active device is allowed with a warning in the signed text. (7) After acting, the outcome is shown and the item leaves Waiting. (8) The signed text is always the gateway's own display. | Matt (accepted the step 50 recommendations in chat, 2026-11-24) |
| 2026-11-24 | <a id="d33-c4"></a>**D33-C4 — step 51, the operator beside the portal (reads D33(4)):** (1) the operator pane stays its own page: `purser-admin pane`, 127.0.0.1 only, the token link, data only through the owner-only operator socket; it takes the portal's look and links to the portal, and the portal never shows or links to operator controls. (2) New read-only views: the portal (origin, port, live sessions by person and device, never a token or its hash), notices (counts, subscriptions by person and device, the push host only) and every person's devices with status (never keys or credential IDs). (3) One new stop-only action, signing everyone, or one person, out of the portal, with a typed confirmation. (4) It reaches the service as operator-socket views `view.portal` and `view.devices` and the stop `portal.signout`, journaled like other operator actions. (5) The pane's localhost, token, Host, Origin and header protections are unchanged. | Matt (accepted the step 51 recommendations in chat, 2026-11-24) |
| 2026-11-24 | <a id="d34"></a>D34: **the golden path: one person, one Bosun report, one external effect** (from MAI's recommendations). (1) Hermetic first (lab mail receiver, a fake model through the typed operation), then a `--real` mode with Matt's iCloud mail and Gemini accounts named in the grant. (2) One machine (the PC) first. (3) Matt approves routine things on the iPhone portal (Bosun's scope, renewals, the mail); the PC helper is used once, to admit the coordinator with a zero-operation invitation (D28-C2). (4) Bosun asks for a fresh root 24 hours before its current one ends; unapproved, the next run waits and says why, never falling back to anything wider. (5) Two model calls per analyst per run, from a pool that can't touch the report's email. (6) The email is always approval-required, to Matt's inbox. (7) Interim setups are left alone; the signed path is a separate command. (8) Slice 12 writes and rehearses the upgrade guide on disposable state. Built as Bosun slices 10 (signed setup and renewal), 11 (typed Gemini) and 12 (`bosun golden`). | Matt (accepted the golden-path recommendations in chat, 2026-11-24) |

## Dispositions

On 2026-10-04 Matt resolved every pending proposal through [note 57](design/57-decision-sheet.md). The previous list of about 55 proposed rows is in git history.

| Status | Notes |
|---|---|
| **Decided** | D1–D34, their dated clarifications and amendments, and Batch A, in the log above |
| **Working spec**: adopted for the prototype, expected to change | 19 (beyond D3), 31, 32, 34, 38, 39, 40, 46, 49, 50, 51 |
| **Deferred**: no further work until pulled back in | 06, 22 (beyond D8), 24, 25, 26, 27, 30, 35, 36, 47, 48, 52, 53, 54, 55 |
| Exercises, not decisions | 29, 44 |

## The next questions

**Superseded 2026-10-04:** note 57 resolved this backlog, and [note 58](design/58-test-plan.md) gives the testing path. The list below is kept as history.

The expanded pass is synthesized in [note 37](../archive/reviews/37-research-focus-2026-10-03.md). It recommends a bounded service claim and names which stronger guarantees need separate mechanisms. The detailed backlog below remains useful for reviewing individual proposals.

Work resumed 2026-10-02 after the pause following reviews 14 and 15. Matt accepted the owner-only boundary in note 16 and the held-lease expiry recommendation in note 17. He then authorized continued conceptual exploration through the current usage allowance, including name ideas. New design choices remain **Proposed**; that invitation is not recorded as individual acceptance of every recommendation.

1. **Review the proposed defaults.** [Note 18](../archive/proposals/18-policy-evaluation-contract.md) recommends bounded operator approvals, owner-only changes to approval power, and exact fresh authentication for broad grants. G1 and G3 now have specified proposals beyond the accepted owner-only boundary.
2. **Review the service boundary.** [Note 19](../archive/proposals/19-capabilities-and-service-commits.md) specifies object handles, forwarding, shared limits, and commit ordering. [Note 17](../archive/proposals/17-delegation-lifetimes.md) distinguishes session provenance from live background dependencies; held leases no longer extend background authority.
3. **Choose the claim for a hostile owner.** New gap G8 in [note 13](design/13-threat-model.md): user consent is enforced within a trusted base, but an owner who can replace that base may bypass it. Stronger protection requires a different trust boundary.
4. **Prepare the service experiment when the project leaves the conceptual stage.** [Note 20](../archive/proposals/20-service-prototype-brief.md) supplies nine acceptance tests. Choose concrete peer binding and confinement before building; a model alone is not security evidence.
5. **Recovery and time:** review [note 22](proposals/22-keys-and-recovery.md) and [note 23](../archive/proposals/23-trusted-time.md), including G9's background-key exposure and G10's limits on recording offline recovery. They specify contracts, not a chosen cryptographic or hardware mechanism.
6. **Review the platform vocabulary and access predicates.** [Note 32](../archive/proposals/32-action-vocabulary.md) names operation families; [note 42](../archive/proposals/42-access-classes-and-composition.md) proposes narrow/broad classification and resource composition. The concrete vocabulary, kept-access rules, and predicates remain unaccepted and unimplemented.
7. **Updates and storage:** review [note 25](proposals/25-updates-and-rollback.md) and [note 26](proposals/26-storage-pressure-and-backup.md). G5 and G7 now have proposed contracts; they still need concrete mechanisms and tests. G11 records the cache-classification limit. Continue with peripherals (G4), compatibility escape routes, and ordinary human workflows.
8. **Names can wait.** [Note 24](../archive/proposals/24-name-shortlist.md) now records broader collisions, Bracken's provisional appeal, and the new candidate Ternstead. Fourth OS remains the working title.
9. **Test the retained-copy counterexample before strengthening confidentiality claims.** [Note 28](proposals/28-retained-output-restrictions.md) proposes a persistent output boundary. The current rule against simultaneous standing private-data and unlimited outbound grants does not alone prevent later disclosure of copies.
10. **Read the ordinary tasks and trusted-input contract together.** [Note 29](proposals/29-everyday-workflows.md) keeps routine work familiar; [note 30](proposals/30-trusted-input-and-lock.md) specifies what evidence a protected human operation needs. G2 and G4 have proposals, not proven mechanisms.
11. **Choose the recovery currentness claim.** [Note 33](../archive/proposals/33-authority-state-and-freshness.md) distinguishes protected same-device continuity from an offline restore onto new hardware. A self-contained older backup cannot prove that it contains the newest revocation or consumption state; G13 records the possible fork.
12. **Review managed notice and departure.** [Note 29](proposals/29-everyday-workflows.md#proposed-notice-contract) proposes durable subject-visible notices and explicit takeover of operational entitlements. It does not yet establish how a departed person can read later records after work access ends.
13. **Classify the protected update path.** [Note 25](proposals/25-updates-and-rollback.md#what-counts-as-an-ordinary-update) preserves A7 for boot-chain state and recommends initial owner review for enforcement-core changes. The actual component vocabulary and resulting confirmation frequency remain untested.
14. **Compare actual candidate boundaries.** [Note 48](reviews/48-enforcement-foundation-comparison.md) researches Windows/Linux host containment and capability primitives without selecting a foundation. Its questions require actual isolation and effect evidence, not a platform label.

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

Earlier proposal retained as context. [Note 17](../archive/proposals/17-delegation-lifetimes.md) develops it and records the accepted held-lease expiry rule; [note 18](../archive/proposals/18-policy-evaluation-contract.md) supplies the newer proposed authentication checks.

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
