# Gateway step 38: waiting-work notices and PC passkeys

2026-10-20. D28's person helper now monitors requests/recoveries without a browser.
Matt also asked to approve from this PC, including an iCloud/phone passkey through
QR authentication. This adds that browser chooser without changing gateway
authority, enrollment/recovery policy or schema 6. The live service, real private
files, system settings and existing device enrollment were not touched.

## What changed

The standalone helper polls effect approvals, root requests, account changes and
recoveries in the background. It refreshes live owner handles itself. Pending
work submits a generic native notice on macOS. Recovery takes priority and is
flagged in the terminal and page on every helper start. No request text, owner
name, account, recipient, key or handle is put in a normal notification.

Notifications never decide anything. Polls use existing read-only operations.
The waiting set is deduplicated during a helper run; a restart discovers it anew.
Failed submissions remain unseen and retry after 30 seconds. A failed/malformed
gateway poll is stale, never an empty success. Last-known counts/recovery warnings
remain visible. Recovery discovery does not depend on a live effect grant. A
separate page banner keeps updating while the exact approval display is open.
Authoritative expired/revoked responses remove a legacy handle from the helper's
in-memory cache, avoiding repeated denial records. Transient failures do not.

The macOS adapter uses constant AppleScript with text arguments, no shell, and a
five-second subprocess timeout. It returns submission status rather than claiming
delivery. Unsupported platforms keep terminal/page warnings. `notify-test` submits
a generic local notice without reading a saved identity or reaching the gateway.
No notification/security settings are changed.

The passkey page now offers browser choice, local device, or phone. It no longer
forces local-only enrollment. A phone selection guides the browser toward hybrid
QR authentication; the browser/OS generates the QR code. User verification stays
required, with the same ES256 key, enrolled credential ID, challenge, exact display
digest, localhost relying party/origin, pinned TLS and verified person session.
The phone's native prompt authenticates the person; it does not display Purser's
scope, which must still be reviewed on the PC.

This PC enrolls as a separate person device with its own helper session key, using
an existing device's signed pairing code. It does not copy the Mac's session or
extract an iCloud passkey. Existing first-key/72-hour recovery rules stand. A
Windows browser can serve as the UI while the helper runs in WSL; native Windows
Python is also possible. Documentation includes the exact manual pairing flow.

The loopback person page now checks Host and POST Origin, avoids cached/referrer
data, and prevents framing. These checks protect the PC approval display against
foreign-page requests; they do not authorize an effect or weaken passkey checks.
Failed request-display retrieval also discards the old signing context and offers
no approve button; a stale cached request cannot be signed without showing it.

## Migration and saved state

No migration or new persisted helper state. Released gateway migrations 1–6 stay
unchanged. Notification acknowledgment is process-local, so waiting recovery is
announced again when the helper starts. Existing fixtures and Bosun source remain
unchanged. The helper's existing session file is never read by these tests except
where a synthetic test path is explicitly supplied.

## Result

**964 gateway tests passed** (427.48 s), followed by **304 process tests
three consecutive times** (293.18, 289.50, 292.43 s), then **339 Bosun tests**
(517.00 s). The independent Node page probe passed after those runs.
Code/test source hashes stayed unchanged throughout.

A clean **74-test** baseline and clean JavaScript probe preceded mutation. All
**19 planted bugs** were caught: private notice content, script injection,
duplicate notices, failed-notice consumption, hidden recovery, partial empty
success, recovery coupled to expired grants, busy retry, repeated dead-handle
polling, Host/Origin/frame checks, stale cached display, missing-display
approval buttons, forced local enrollment, registration/assertion verification,
wrong credential ID and wrong challenge. Each ran alone against its relevant
Python tests (`-x`) or JavaScript probe, with original source bytes restored.

The final audit verified the entire released migrations 1–6 module unchanged,
fixture provenance/original versions, unique test basenames, LF and no Bosun edits.

The unit tests capture the native invocation rather than showing a real desktop
notification. They cover privacy, data/code separation, deduplication, bounded
retry, offline/stale state, recovery priority/restart, partial source failure and
background polling without a browser. Named vulnerable controls demonstrate each
protection's failure. Real process tests observe pending decisions/accounts in
SQLite and absence of mail through the observer, then use the unchanged passkey
flow to decide. Recovery cancellation still works with an expired effect grant.
HTTP tests exercise hostile Host/Origin and frame policy against the actual page
server. The existing multi-device tests cover signed enrollment and revocation.

`tests/person_page_probe.js` executes the actual rendered enrollment script in
Node with browser stubs. It checks all three chooser modes, required verification,
exact challenge and credential ID, and enrollment options. To repeat it with Node
installed, pipe rendered enrollment HTML from `purser_person.PAGE` with
`__MODE__` replaced by `enroll` into `node tests/person_page_probe.js`.

## Limits

- **Hardware verification remains.** WSL/software passkeys and the JavaScript
  probe do not prove native Windows Hello, this PC/iPhone's localhost QR flow or
  visible macOS delivery. No Mac/phone was connected or actual passkey created.
- Apple documents [nearby-device/iCloud passkey creation and use](https://support.apple.com/en-euro/guide/iphone/iphf538ea8d0/27/ios/27);
  Microsoft documents [Windows cross-device authentication](https://learn.microsoft.com/en-us/windows/apps/develop/security/reference).
  Available UI, Bluetooth/internet requirements and provider behavior depend on
  the installed OS/browser. No settings are changed to make it work.
- iCloud-synced keys follow Apple's storage/sync/recovery trust. Purser receives
  public keys and assertions; it does not attest hardware binding. That was also
  true of the existing `attestation: none` enrollment.
- [Apple's notification command](https://developer.apple.com/library/archive/documentation/LanguagesUtilities/Conceptual/MacAutomationScriptingGuide/DisplayNotifications.html)
  can submit successfully while OS settings suppress delivery. Notices have no
  approval action or guaranteed click-through; open the printed local page.
- The helper must be running and connected to discover new work. This slice adds
  no push service, Windows-native notifications, auto-start or offline delivery.
- Explicit MCP/client onboarding remains outstanding; agent tools still cannot
  manage credentials or approve requests. The live installation is unchanged.

## Open choices for Matt

Which real device/provider to enroll first, and whether native Windows notices or
a packaged auto-start helper are wanted later. No new authority policy or live
cutover choice is made here; QR-capable PC approval follows Matt's direct request.

## Requests

Run a deliberate hardware smoke test after review: pair this PC with an existing
device's signed code, create/use an iPhone passkey via the browser, and confirm a
generic Mac notice appears with `notify-test`. Explicit client onboarding is the
next D28 coding slice. Locker recovery/rewrap, OAuth and the real scheduled report
demonstration remain separate work.

## Files

This step changes or adds **11 files**, committed with these explicit paths:

- `README.md`
- `SPEC.md`
- `gateway/README.md`
- `gateway/device/README.md`
- `gateway/device/purser_person.py`
- `gateway/protocol.md`
- `gateway/reports/gateway-38-device-notices.md`
- `gateway/tests/person_page_probe.js`
- `gateway/tests/test_person_notifications.py`
- `gateway/tests/process/test_person_notices_process.py`
- `gateway/tests/process/test_pairing.py`
