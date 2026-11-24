# Gateway step 47: the portal listener and a read-only person view

2026-11-24. The first step of [D33](../../docs/decisions.md#d33), the Purser portal. No schema
migration and no wire protocol change. The live service, Tailscale, and Matt's private files
and system settings were not touched. Bosun is unchanged.

## What changed

- **`purser/portal.py`** is a new HTTPS listener inside the service, configured by a `portal`
  entry in `service.json` (origin, certificate, key, and optionally the listen address and
  port). The origin must be `https://` plus a host name. TLS 1.3 only. The certificate is
  reread when its files change, so a renewed `tailscale cert` needs no restart.
- **Sign-in is a passkey bound to the portal's own origin** (D33(5)). The page asks for any
  discoverable passkey on the portal's relying party, with user verification, over a
  single-use random challenge. `Broker.portal_signin` accepts it only from an active passkey
  device of a person enrolled for exactly that relying party ID and origin. A passkey the
  device helper made on `localhost` doesn't count. Every failure gets the same answer, and
  none is journaled (D32-C1). A success is journaled as `portal`/`signin`.
- **Sessions** are random bearer tokens kept in the page's `sessionStorage`, with no cookie.
  The gateway keeps only their hashes, in memory. A session ends after 15 minutes idle,
  8 hours in all, at sign-out, at a restart, and on its next request after its device is
  revoked or retired (`Broker.portal_device_live`, checked every time).
- **Read-only views** of the signed-in person's own state: what's waiting (approvals under
  their live roots, root requests, account changes), each with the gateway's exact display
  text; their root grants without handles; accounts; documents and shares; and devices,
  marking the current one. No request names a person.
- **Request checks:** an exact `Host` on every request; the exact `Origin` and
  `X-Purser-Portal: 1` on every POST; JSON bodies up to 8 KiB; only GET and POST. At most
  64 connections at once, each handshaking on its own thread, with a 15-second read
  timeout. Strict headers (CSP with only the portal's own files, HSTS, no-store, nosniff,
  COOP/CORP, no referrer).
- **The page** (`purser/portal_assets/`) is mobile-first and installable as a home-screen
  app (manifest and icon). Every value is built as text. Its tabs: Waiting, Grants,
  Accounts, Documents, Devices.
- **The service** validates the `portal` setting at startup (a bad origin stops it), starts
  the portal before its ready line, reports `portal` in `status`, and stops it on shutdown.

Design choices made here, within D33 and the step 47 sub-choices Matt accepted:
a discoverable-credential sign-in (no person name is typed, so the sign-in page can't be used
to find out who is enrolled); a challenge used up by any attempt; in-memory sessions that
a restart ends (failing closed); and certificate reload on file change.

## Result

- **47 new tests:** 41 in `tests/test_portal.py`, running the portal on a real HTTPS socket over
  an in-process broker, and 6 in `tests/process/test_portal_service.py`, against a running
  service with outcomes read from the state database. Each of the nine `portal_*` broken
  builds has a test that fails on the real build and succeeds on the broken one.
- Full gateway suite: **1221 passed** in 762.34 s (1,174 before, plus 47). One stray
  `Traceback` line went to stderr early in the run without failing anything. It didn't
  come back when the first process file was rerun alone, and those tests don't use the portal.
- Process suite, **three consecutive times**: **329 passed** (414.09 s, 394.09 s, 443.19 s).
- **22 of 22 planted bugs caught** after a clean baseline, each restored byte for byte.
  Five survived the first pass, and each now has a test:
  - dropping the enrolled-origin match: a device enrolled on `localhost` whose key signs
    an assertion naming the portal is now refused, because the enrollment record binds;
  - a Host check by prefix: `portal.test:9999` and `portal.test:8755.attacker.example`
    are refused;
  - accepting the token under any scheme: only `Bearer` counts;
  - not pinning the origin's port: a passkey enrolled for the same host on another port
    is refused (a relying party is the host alone).
  A fifth (a non-view path served as a view) is now caught by a check that unknown GET
  paths are `404`.
- Bosun was not rerun: nothing it uses changed.

## Limits

- **No portal passkey can be enrolled in a running service yet.** The pairing frame still
  accepts only `localhost` passkeys. Step 48 adds enrollment on the portal origin (QR code,
  the D20 add-device action signed on an enrolled device). Until then, positive sign-in is
  proven by the model tests over real HTTPS, and by the process tests on the
  `portal_any_origin` switch.
- **Read-only.** Deciding, revoking and sharing from the portal come in step 50; the page
  says to use the device helper.
- **No signature counter check.** A cloned passkey isn't detected by its counter; the
  approval path doesn't check counters either.
- **The page code comes from the gateway** (D33(1)): a compromised gateway could show one
  thing and ask for a signature on another. Accepted by D33, within the trusted base (G8).
  In this step the portal signs nothing except sign-in.
- **Not shown on a real phone.** No iPhone or Tailscale certificate was used; the browser
  side was checked with a software passkey and a lab certificate. Hardware checks are W10.
