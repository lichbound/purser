# 42. Access classes and composing permissions

> **Filed in the archive 2026-10-21:** Accepted D5. Composition principles adopted; the original desktop access taxonomy exceeds the current gateway surface.
> Filing preserves the original decision/evidence status below; it does not accept later extensions or mark every mechanism complete. See the [proposal review](../../docs/proposals/README.md) and [current status](../../STATUS.md).

> **Status 2026-10-04 ([note 57](../../docs/design/57-decision-sheet.md)):** Accepted (D5). Where this header conflicts with an inline **Proposed** label, the header wins.

**Proposed — 2026-10-03.** Recommends a mechanical interpretation of the narrow/broad distinction in [note 12](../../docs/design/12-apps.md). It also clarifies how [note 18](18-policy-evaluation-contract.md) checks several resource authorities without merging them into ambient rights.

The recommendation: classify the authorization route and resource relationship, then apply every consequence. Do not use "small," "safe," or the app's description as the boundary. A small unattended read of someone else's file can still need broad approval; a deliberately picked large folder can grant substantial session access.

## Four routes, with separate consequences

| Route | Mechanically identifiable basis | Proposed treatment |
|---|---|---|
| Human selection | Trusted event names the receiving context, object or rooted scope, operations, and session | Use the decided picking route; no second ordinary permission prompt |
| Narrow installation/runtime grant | Existing signed rule names this app/data context's own storage or explicit destinations and finite background bounds | Instantiate only that declared envelope; no new discretionary approval at install |
| Broad standing delegation | Access to other user/app data without a current pick, observation/control of human interfaces or other programs, or a delegation-enforcing service role | Exact human approval or an existing bounded owner-signed rule, plus required affected-user consent |
| Reserved authority/platform change | Actual effects invoke owner-only or other group A rows | Use the request matrix and trusted human executor; an app permission cannot cover them implicitly |

The rows preserve the existing model. A proposed category must fit an explicit resource predicate in the declaration. Unknown resource relationships or effects are not silently classified as narrow.

Narrow does not mean harmless. It describes which fixed preauthorization can apply. An app may damage its own accessible data or misuse a named destination. The owner must bound the envelope and the storage/output contracts must still hold.

## Proposed mechanical boundary for standing access

Treat a standing delegation as broad if it reaches a user data domain outside its admitted app/task domain, a human interface object, another program's control surface, or service-enforcement authority. Size alone does not decide it. A single independently held calendar can be broad; a large rebuildable cache in the program's own domain need not be.

"Own" is the protected app/user/task relationship in [note 35](../../docs/proposals/35-program-identity-and-app-storage.md), not a filename prefix or the worker saying it created a copy. Importing private data into an app store does not establish that the data has become safe for unrestricted output. G12's retained-copy limit remains; this classification does not claim semantic data tracking.

A named network destination can fit a narrow install rule only if that exact rule already authorizes its operations and limits. An authenticated endpoint that can execute arbitrary outside purchases is not a harmless update channel because it has one name. The actual effect vocabulary and any group A consequences still apply.

Authority over the camera, screen, clipboard, or input also requires the affected person's consent on a machine with a user principal. Owner policy may permit the workflow, but cannot supply that consent. Kiosk designation follows its separate accepted owner-only transition and data guards.

## A picked folder may still be powerful

The accepted rule grants what the person deliberately picks. If the trusted surface offers recursive read/write over a home folder, that action can hand the tool a large amount of data for the session. The UI must state the rooted scope and operations accurately.

Do not describe that as a tiny permission merely because it used a picker. Nor silently convert it into standing background access. A proposed managed policy can restrict which recursive selections are permitted; the personal path should show the real selection rather than manufacture an unrelated management queue.

The browser exception to item 7 permits unrestricted destinations alongside picked access. It therefore permits disclosure of a file deliberately handed to that browser. A large picked scope can make that exposure large. This is an accepted authority choice, not proof of content safety or that the person anticipated each upload.

Kept access needs its specified mode: the proposed trusted recent-list reactivation in [note 29](../../docs/proposals/29-everyday-workflows.md) does not authorize unattended scanning. An actual standing background grant over recent objects is a distinct delegation with its own approval and lifetime.

## Composition requires all of the relevant rights

For each protected effect, identify its resources and operations. Each requirement needs a current authorized path. The task context in [note 41](41-authority-contexts-and-human-intent.md) must be allowed to use that path. Required consent and reserved human confirmation are additional conditions.

| Operation | Required authorities | What is not acquired |
|---|---|---|
| Copy selected file into a selected creation slot | Source read; destination creation; valid transfer/domain policy | Sibling reads, directory enumeration, arbitrary replacement |
| Replace a document version | Write/publication right over that object, current storage/lease treatment | Delete or rename of unrelated entries |
| Move an entry | Appropriate object and source/destination namespace rights, with alias semantics | General authority over every object in either directory |
| Send a report through a service | Report read/transfer; service send to the named recipient; all relevant quantity pools | Mail credentials or another recipient |
| Format a selected external drive holding protected history or keys | Storage operation plus every protected-history/key consequence | A5-only approval that hides owner-only effects |
| Observe a managed user's screen | Current owner/operator envelope and affected-user consent for that surface | Consent for another user, input control, or protected confirmation surfaces |

Several narrow grants can authorize distinct requirements of one operation. This does not mint a new broad parent capability or remove any dependency. If two routes cover the same requirement, use and record a valid permitted route; the caller cannot use that choice to substitute another context's authority or shed a persistent restriction.

The expiry of one required path stops that composed operation. The validity of the others cannot supply the missing right. A local result already published under valid rights remains even if a later send path fails.

## Check reachable combinations as well as individual calls

Item 7 prohibits holding standing private-data access together with open-ended outbound access. Checking only the single grant presented for a particular read or send would miss the combination. Check authority acquisition and context transitions against the context's other reachable authority, then check actual operations again.

The worker cannot hide a second usable channel by naming a different grant in its payload. Nor can a helper with broader unrelated power become a substitute route. Confinement and the service intersection must close those paths; independent misuse by a trusted semantic service remains its admitted limit.

Ending source access does not eliminate plaintext already read. A later output expansion can still disclose retained copies unless note 28's stronger persistent domain restriction participates. The current combination check and the stronger lifetime restriction are separate claims.

Budgets also compose by applicability. An exhausted send allowance need not forbid an otherwise valid local edit; it forbids that send. A task-wide storage or computation ceiling, if declared, applies to every operation charged to it. Do not invent a fresh budget because a different resource path or worker ID was chosen.

## Defaults I recommend reviewing

- Keep own-store indexing without outbound access inside an explicitly finite narrow install envelope.
- Treat unattended access to externally selected user data as broad, even if the scope is one file. Preapproved backup templates can keep scheduled runs quiet.
- Keep trusted manual open/save and recent-list reactivation free of a second routine confirmation.
- Make recursive selection and background continuation explicit at the original selection/setup surface.
- Keep the reserved owner matrix independent of app-access categories and compose all actual effects.

These are proposed operational rules. They do not newly accept a default duration, a semantic classifier, or a blanket grant for every app signed by the same publisher.

## Paper checks

Test one-file unattended access, a deliberately picked recursive folder, a saved bookmark after logout, imported data in an app store, two individually plausible grants whose reachable combination is forbidden, and a valid copy needing separate source/destination rights.

Also test a broad approved grant with no remaining send allowance: local preparation may still be eligible, but dispatch is denied. A test that denies everything does not establish useful composition. The predicate vocabulary, context isolation, and effect normalization still need mechanisms before these outcomes can be claimed as enforced.
