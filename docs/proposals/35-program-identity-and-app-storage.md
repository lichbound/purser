# 35. Program identity and an app's own storage

> **Suitability review 2026-10-21:** Partial fit: authenticated worker versus attested code. See the [current assessment](README.md#retained-proposals). Existing decisions and deferrals below remain in force; this review does not authorize implementation.

> **Status 2026-10-04 ([note 57](../design/57-decision-sheet.md)):** Deferred (Batch C): no further work until pulled back in. Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-02.** Makes "a program starts with its own storage" in [note 12](../design/12-apps.md) precise. It also develops identity continuity from [note 25](25-updates-and-rollback.md), without selecting a signing or launch protocol.

## Own storage needs a context

An installed app identity is not a grant over every person's data held by that app. Bind a storage domain to the verified app identity, user or machine-owned context, and any task compartment needed by its output policy.

| Store | Default context | Access condition |
|---|---|---|
| Interactive app settings and data | App identity plus this user's data domain | Valid session authority for that context, or a separate explicit background grant |
| App cache | Same app/user context; restricted task context where applicable | Bounded cache contract; no cross-user private cache sharing |
| Private assistant result store | App/task domain with its persistent restrictions | Current object rights and the output policy proposed in note 28 |
| Machine service state | Named machine-owned service resource | Explicit service grant, not whichever user happened to start it |
| Public runtime inputs | Owner-approved immutable code/libraries or public resources | Declared read/execute profile; no general host-home or configuration access |
| Shared app data | A named shared data domain | Explicit participants and operations; no sharing merely because the app package is common |

Unclassified writes in these stores remain user data by default. The context identifies whose data and which restrictions apply; it does not reclassify a private result as public because the program created a new file.

Private thumbnails, indexes, and cached content must not enter a globally readable cache. Public immutable resources can be shared without making private caches shared. The resource manager needs this distinction before deduplication or cache reuse crosses user/task domains.

Logout ends interactive access. Approved background work can retain only its explicit data domains and lifetime. The application binary remaining installed does not keep every user's private store open.

## Two identities, both useful

| Identity | Used for |
|---|---|
| Stable authorization identity | Owner-approved publisher/source, app identity, channel, and authority contract; lets valid grants continue across eligible updates |
| Running instance identity | Supervisor-established process/instance, admitted code generation, user/task context, and initiation lineage; binds actual calls and capabilities |

The stable identity does not claim every future version is harmless. The running identity does not reset a persistent grant, quota, or output restriction every time a PID changes.

The trusted launch path establishes both. A caller-supplied package name, executable path, PID, or signature string is insufficient. Record the admitted generation so a historical action remains understandable after updates or publisher-key rotation.

Capabilities name eligible recipients and the live context they may use. A different program cannot claim an app's old grant by copying its display name. Reinstalling or restarting does not automatically revive expired rights.

## Identity is not behavior verification

A signed app can run plugins, interpreters, downloaded code, or a JIT. Those influence behavior inside its granted scope. Verifying the initial artifact does not establish that every executed instruction comes from an independently reviewed publisher.

Recommended policy choices:

- Record which code-loading modes the admitted app contract permits.
- Keep plugins/helpers inside the app's effective scope and task restrictions unless a separately authorized transfer narrows and binds their access.
- Do not silently give a helper its unrelated standing powers when it acts for this caller. The service/deputy rules still apply.
- Treat a publisher/channel or authority-contract change separately from an ordinary eligible version update.

A compromised approved source can misuse existing scope. Narrow grants and source visibility reduce that risk; identity cannot remove it.

## Scripts and terminals

A signed interpreter is not a signature over every script it runs. A terminal workspace can intentionally permit mutable project code to run within the selected workspace bounds. The permission view should describe that profile instead of presenting all children as trusted because the shell is signed.

For a sensitive unattended script, bind the approval to a defined source identity and code/configuration revision, or explicitly approve a mutable-workspace execution profile with its risks. A changed script cannot inherit a stronger exact-code approval without re-evaluation.

Loading a script is not a human picking event for all resources it later requests. Synthetic input from that script also cannot approve a broader grant. Helper launch retains the initiating lineage and the appropriate actor mode.

[Note 41](../../archive/proposals/41-authority-contexts-and-human-intent.md) separates program identity from protected authority contexts. A narrow assistant worker cannot share an editor's unrelated manual handles and still claim narrow task confinement. The actual isolation and transfer route, rather than an app-supplied task label, must preserve that boundary.

Current grants apply across script invocations only where their signed rule says so. Issuance and aggregate budgets remain shared; changing the script path or invocation label does not mint a new allowance.

## Browser and other multi-resource apps

A browser contains many sites, credentials, and origins. Treating all untrusted page content as the browser's trusted identity would defeat useful isolation. Similarly, a mail client can contain several accounts, and an indexer several stores.

The host can confine the app and its bridges. Resource partitioning inside it needs a declared, trusted enforcer and a meaningful finer vocabulary. Chromium's site-isolation documentation describes browser checks and isolation against hostile renderer access to other sites' data. This is relevant prior art for nested trust boundaries, not proof of this OS's contract. See [Chromium Site Isolation](https://www.chromium.org/Home/chromium-security/site-isolation/).

The realistic early design reuses an existing browser while bounding its host file, device, credential, and assistant bridges. It does not require writing a new browser. The browser's own resource enforcement remains a substantial trust relationship, just as S3 names the mail service's semantic trust.

Open-ended browsing permitted by the decided picked-data exception does not establish that web content cannot misuse information explicitly provided to it. A standing host-document assistant bridge is different authority and must not quietly appear in every page's renderer.

## Tests worth adding

Run the same app for two users; try cross-user private-store access and cache reuse. Substitute a same-named package from another source. Update code without changing its budget/lifetime. Restart a restricted task into a supposedly clean store. Run a modified script under an exact-code grant. Feed a helper private input while it holds unrelated standing powers.

Observe resource access and outputs, not just whether the launch metadata looks correct. The identity format, protected launcher, shared-store rules, and nested resource contracts still require concrete design.
