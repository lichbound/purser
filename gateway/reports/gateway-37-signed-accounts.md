# Gateway step 37: owner-signed accounts (D28/D30)

2026-10-20. Person-account management now follows the account owner's signature
in signed mode. Matt approved immediate, explicitly audited operator emergency
revocation. Claude's review is deferred until this session finishes. All state,
credentials, devices and providers used here are synthetic and disposable. The
live service and real private files were not accessed. Bosun code is unchanged.

## What changed

Add/import/rotate prepare a five-minute request instead of installing a credential
after cutover. The paired person can prepare their own change too. Adoption
confirms ownership of an interim account without changing credential version,
revocation or grants. Owners can sign revocation; operators retain immediate
emergency stop. Service accounts keep their operator CLI policy and budget flow.
Before configured cutover, person administration remains explicitly interim.
Removing caps cannot reopen unsigned person changes after the durable latch.

Pending credentials are AES-GCM ciphertext in a separate table, sealed with the
target reference/version as associated data. They are never active credential
versions before consent. Exact retry input uses a data-key-derived HMAC, avoiding
an offline password-guessing oracle. Secret text is never in the signature
display, journal, browser, pane, SDK result or CLI output. Configuration stays
public and immutable; credentials are entered with hidden terminal prompts or
read from the explicit owner-only mail import inside Purser.

The signature binds request ID, fingerprint, exact display digest and decision
in a separate `purser-account-v1` domain. The fingerprint covers owner, preparer,
action, public configuration, current account revision/state, credential metadata
and the sealed bytes' commitment. Only an active owner device can decide. A
wrong owner, modified display or cipher, expiry, consumed request, uncertain
clock or lack of audit room refuses. The owner page includes account requests
and ownership/revocation controls; terminal helper add/rotate stages a request
and leaves approval to that page. No credential-management tools are added to
the agent SDK/MCP interface.

Decision and activation are one transaction: credential version, account,
legacy-mail retirement when applicable, public signature proof and audit. Failed
activation restores both SQLite and the journal cache. Old credentials remain
redaction-only. Every audited account mutation advances a revision. This catches
a repeated emergency stop of an already revoked account, whose visible version
and revoked flag otherwise would not change. An older pending rotation cannot
undo that stop; a newly prepared and signed rotation can deliberately resume it.
Held effects, IDs, reservations and grants remain unchanged.

## Migration and saved state

Schema **6** appends `account_changes` and `account_revisions`, with no edits to
released migrations 1–5. Existing accounts need no rewritten rows. The revision
baseline is zero until a new audited mutation. The normal copy-first,
transaction/version-bump and newer-state refusal rules continue.

`state-step36` is generated using `git archive c421792` and that release's own
Bosun-independent gateway code. It carries earlier completed and held effects,
accounts, encrypted versions and sessions, then adds an enrolled synthetic
person, pending/approved root requests with proof, and the durable cutover latch.
Migration preserves every row, original effect IDs/reservations and request
meaning; replay issues no work. Fixture keys are explicitly public synthetic
material. Generation scripts and provenance hashes are included.

## Result

**928 gateway tests passed** (461.99 s), followed by **293 process tests
three consecutive times** (292.08, 285.24, 293.98 s), then **339 Bosun tests**
(534.33 s), with unchanged code/test source hashes throughout.

A clean **176-test** baseline preceded mutation. All **19 planted bugs** were
caught: signature, exact display, owner, expiry, cipher binding, stale baseline,
repeated-stop revision, one decision, transaction, private display, public
input oracle, early publication, staging encryption, operator bypass, emergency
audit, request replay, audit room and uncertain clock, and startup readiness. Each ran alone against
the relevant file with `-x`, followed by byte-for-byte source restoration.

The final audit verified released migrations 1–5 unchanged, fixture provenance
and original versions, unique test basenames, LF source and no Bosun edits.

Named vulnerable controls cover owner/signature/display, expiry, stale state,
one decision, sealed-byte binding, atomic activation, private views, keyed input
comparison, early credential publication and unsigned operator administration.
The existing Locker plaintext control also covers pending credentials.

Process tests use the real operator CLI/socket, paired standalone helper and
software passkeys. Independent HTTP logs prove which credential was transmitted
before and after approval. SQLite checks verify active versions and revocation.
Pending changes and consumed decisions survive restart. Mail import leaves the
legacy account untouched before approval, retires it afterward, and delivers
through synthetic SMTP with its evidence copy. Source files remain present.

The first verification attempt passed the full suite and two process runs, then
the third caught a test-launcher race: socket existence preceded `listen()` or
startup signal handling, letting a test connect or stop too early. The launcher
now waits for the service's flushed ready banner. A deterministic regression
holds a synthetic child after bind, proving the launcher waits until release.
The full suite and all three consecutive process runs were restarted afterward.

## Limits

- D28 phase 4 remains partial: macOS notifications and explicit MCP/client
  onboarding are still outstanding. The person helper polls.
- A trusted device must display the text it signs. A passkey does not prove the
  display, and an encrypted commitment does not prove a credential is valid.
  A staged operator request clearly identifies the operator as preparer.
- Expired/declined request ciphertext is retained in owner-only state; no new
  retention or deletion policy is chosen here. Locker recovery/rewrap is separate.
- Source files and pre-encryption backups may still contain plaintext. The
  operator retires them deliberately. No live upgrade/cutover was attempted.
- Existing interim accounts are not silently adopted. Owners must review them;
  existing grants keep their prior bounded behavior until expiry or revocation.

## Open choices for Matt

Live caps, upgrade timing and which accounts/clients to move first remain Matt's
choices. This slice uses the approved cutover and emergency-revocation boundary.

## Requests

Next D28 work is macOS notifications and explicit client onboarding. OAuth,
Locker recovery, live upgrade, the real two-machine demonstration and outside
review remain separate work.

## Files

This step changes or adds **37 files**. The commit uses these explicit
paths and excludes Matt's Obsidian workspace and MCP configuration.

- `README.md`
- `SPEC.md`
- `docs/decisions.md`
- `gateway/README.md`
- `gateway/device/README.md`
- `gateway/device/purser_person.py`
- `gateway/protocol.md`
- `gateway/purser/account_changes.py`
- `gateway/purser/accounts.py`
- `gateway/purser/admin.py`
- `gateway/purser/broker.py`
- `gateway/purser/broker_server.py`
- `gateway/purser/display.py`
- `gateway/purser/locker.py`
- `gateway/purser/migrations.py`
- `gateway/purser/operator_views.py`
- `gateway/purser/pane_assets/app.js`
- `gateway/purser/remote.py`
- `gateway/purser/service.py`
- `gateway/purser/smtp.py`
- `gateway/reports/gateway-37-signed-accounts.md`
- `gateway/tests/fixtures/state-step36/broker.db`
- `gateway/tests/fixtures/state-step36/handles.json`
- `gateway/tests/fixtures/state-step36/http.json`
- `gateway/tests/fixtures/state-step36/http35.json`
- `gateway/tests/fixtures/state-step36/locker.kek`
- `gateway/tests/fixtures/state-step36/roots36.json`
- `gateway/tests/fixtures/state-step36/provenance.json`
- `gateway/tests/generate_step36_fixture.py`
- `gateway/tests/make_step36_fixture.py`
- `gateway/tests/process/test_account_changes_service.py`
- `gateway/tests/process/test_root_requests_service.py`
- `gateway/tests/test_account_change_migrations.py`
- `gateway/tests/test_account_changes.py`
- `gateway/tests/test_migrations.py`
- `gateway/tests/test_root_request_migrations.py`
- `gateway/tests/process/test_service.py`
