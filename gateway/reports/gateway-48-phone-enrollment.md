# Gateway step 48: adding a phone on the portal

2026-11-24. The second step of [D33](../../docs/decisions.md#d33), as decided in
[D33-C1](../../docs/decisions.md#d33-c1). No schema migration and no wire protocol version
change. The live service, Tailscale, and Matt's private files and system settings were not
touched. Bosun is unchanged.

## What changed

- **A QR code from the helper.** With a portal configured, the device helper's signed `pair`
  action now gets the portal's origin back and shows `https://<portal>/#enroll=<code>` as a
  QR code, next to the code itself. The code is in the fragment, which a browser never sends
  to a server. The QR code comes from a small encoder in `purser_person.py` (byte mode,
  level M, versions 1–10), with no new dependency. A window a person's own device opens now
  lasts up to 600 seconds; the operator's windows stay at 300.
- **The phone enrolls on the portal.** `POST /api/enroll/begin` gives a challenge of its own
  kind, so a sign-in challenge never enrolls and an enroll challenge never signs in. The
  page creates a discoverable ES256 passkey with user verification and shows the key's
  fingerprint, computed on the phone itself. `POST /api/enroll/finish` checks the creation
  (`webauthn.check_registration`): `webauthn.create`, the challenge, the origin, not
  cross-origin, the relying party hash, user present and verified, an attached credential
  whose ID matches, and an ES256 P-256 key read from the COSE key in authenticatorData. No
  attestation is checked. **Only then is the code used up**, so a bad attempt doesn't burn it.
- **Pending until confirmed.** A device added under a window a person's own device opened is
  `pending`. It signs nothing, can't sign in to the portal, and its session key doesn't speak
  for the person. It becomes active when the person signs the new `confirm_device` action on
  an enrolled device. The action's display shows the key fingerprint and the phone's
  suggested label (up to 40 printable characters, untrusted). It must happen within 600
  seconds. At every start the gateway marks any still-pending device `discarded`. The
  operator's windows (a first key, or a recovery past its wait) still enroll directly, as
  D20 allows.
- **The same rule over the wire.** A helper paired over the wire protocol under such a window
  is pending too, and gets no handles until confirmed; it then asks for them with
  `root.mine`. Without this, someone who glimpsed the QR code could redeem it as a wire
  pairing and skip the confirmation. This changes the wire `pair` reply (it gains `status` and
  `fingerprint`) and the behavior of D20's device-to-device pairing, which now needs the
  extra confirmation; the existing device tests confirm their new devices.
- **The helper's device list** shows pending devices with their fingerprint and label and a
  "Confirm with passkey" button; an unconfirmed device shows as `expired` after 600 seconds.

New vulnerable builds:
- broker: `enroll_without_existing_device`, `pending_device_signs`, `enroll_code_reuse`;
- portal: `enroll_unchecked_create`;
- device helper: `enroll_code_in_query`.

## Result

- **57 new tests:**
  - 34 in `tests/test_enrollment.py`: the broker's rules and the portal's checks over real HTTPS;
  - 15 in `tests/test_phone_qr.py`: the link and the QR structure, plus 8 decode tests that skip
    without `zbarimg`;
  - 8 in `tests/process/test_phone_enrollment.py`, end to end through a running service:
    1. the Mac's helper pairs;
    2. its signed `pair` gives the QR link;
    3. a phone enrolls on the portal;
    4. it can't sign in until the Mac confirms it;
    5. the code works once;
    6. a restart discards an unconfirmed phone;
    7. a wire pairing under the same window waits too.

  Existing tests that paired one device from another now confirm the new device: 4 in
  `test_identity.py` (through its helper), 2 in `test_devices.py`, and the portal's fixture.
- Full gateway suite: **1278 passed, 8 skipped** in 696.35 s (1,221 before, plus 57). The 8
  were the QR decode tests. With `zbar-tools` then installed (at Matt's request), all 8 pass:
  `zbarimg` reads the helper's QR codes back exactly, across versions 1 to 10, including
  version 7 and up, which carry version information.
- Process suite, **three consecutive times**: **337 passed** (415.29 s, 427.69 s, 414.76 s).
- **Planted bugs: 24 of 25 caught** after a clean baseline, each restored byte for byte.
  Four survived the first pass and now have tests:
  - a different fingerprint hash: it's pinned to the documented SHA-256 form the phone computes;
  - operator windows lengthened to 600 s: `pair.open` stays at 300;
  - a pending wire pairing reported as active: the helper's state must say pending;
  - spending the code before checking the creation: a bad creation must leave the code usable.

  Wrong bit order in the QR data survived the structural tests and is caught by the decode
  tests once `zbarimg` is installed. One remains, and is **equivalent**: a missing enroll
  challenge treated as empty is still refused by the creation's challenge check.

## Limits

- **QR decoding needs `zbar-tools` in the test environment.** Without it the decode tests
  skip, and the structural tests alone don't catch a wrong bit order. It is now installed in
  the lab's WSL (`apt-get install -y zbar-tools`). Phone cameras haven't been tried.
- **Discoverable credentials can't be verified.** The page asks for one, but without
  attestation the gateway can't tell; a non-discoverable passkey would enroll and then fail
  to sign in.
- **A pending device can't be declined, only left to lapse.** Removing one early is a later
  addition.
- **Labels are memory-only** (no migration, D33-C1(6)); a confirmed device's label isn't kept.
- **Not on a real phone.** Software passkeys and a lab certificate only; hardware checks are
  W10.
