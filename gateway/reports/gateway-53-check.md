# Gateway step 53: `purser-admin check`

2026-11-24. One of the recommendations MAI sent with its review (a first-run and pre-upgrade
check). Matt chose it as the next step. No schema or wire version change: it adds one read-only
operator operation, `check`. The live service, its state and Matt's private files were not
touched.

## What it does

`purser-admin check [--json]` reports, line by line, **ok**, **warn** (works, but look) or **fail**
(won't start, or unsafe as configured). It exits 1 if anything fails.

- **With the service running,** it asks the service (`check` on the operator socket). The service
  adds what only it knows:
  - whether the clock is certain;
  - whether the Locker is available;
  - effects held uncertain;
  - account health from the last background check;
  - the portal listener, and whether notices can be sent.
- **Without a running service,** it reads the state directory as it is, before anything binds. It
  checks the settings (with the service's own validation, so a `service.json` that wouldn't start
  fails here with the same message), file modes and certificates. It opens the database
  **read-only** for the schema, people and mounts. The checks that need the service are reported
  as skipped.

Both ways it checks:
- **Modes:** the state directory and `service.json` aren't open to others.
- **The Locker backend:** the file backend is noted as a lab choice.
- **Certificates, gateway and portal:**
  - readable;
  - key matches;
  - the portal's certificate names the portal's host;
  - expiry, warned within 30 and 14 days.
- **Authority mode:** interim (no caps) or signed.
- **Lab settings:** lab push settings on a TPM service are flagged.
- **The schema:** current; older (the next start migrates it, saving a copy first); or newer
  (it won't start).
- **People:** people without an active device, and people with devices but no envelope (their
  signed roots can name no recipients or endpoints).
- **Documents and mounts:** unowned documents in signed mode (live only), and mapped directories
  that no longer exist.

It **never reads a credential, key, token or document**, never migrates, and never journals.
The details name only settings, paths, counts and people.

## Choices made here

- Interim mode and the file Locker are **warnings, not failures**. Both are legitimate in a lab
  or during the transition.
- A missing envelope is a warning. The service fails closed for it (D31-C1); the check just says
  why signed roots will be narrow.
- A newer schema, a certificate that doesn't name its host or has expired, a mismatched key,
  open file modes and a missing mapped directory are failures.

## Result

- **12 new tests in `tests/process/test_check.py`,** each running the command as a separate
  process:
  - a fresh lab directory passes, with notes;
  - a `service.json` that wouldn't start fails with the service's own message;
  - an open state directory fails;
  - portal certificate problems are each named: another host, a key that doesn't match, an open
    key file, a missing file;
  - a certificate 5 days from its end warns, and one past its end fails;
  - an older schema is a note and changes nothing on disk, not even a migration or a copy, while
    a newer one fails;
  - against a running service with a portal, signed mode and a paired person with no envelope,
    the live checks show and the envelope is flagged;
  - a staged credential's value never appears, and the journal doesn't grow;
  - a mapped directory that's gone fails;
  - the text report reads as lines.
- Full gateway suite: **1382 passed** in 865.23 s (1,370 before, plus 12).
- Process suite, **three consecutive times**: **362 passed** (553.39 s, 504.56 s, 464.55 s).
  These runs were slower than usual, from host load; nothing failed.
- **12 of 12 planted bugs caught** after a clean baseline, each restored byte for byte. One
  survived the first pass (not failing an expired certificate); an expired-certificate case was
  added.

## Limits

- **The offline check can't test the Locker's key.** Unwrapping it would use the TPM; it does
  report the chosen backend.
- **It hasn't been run against the live service.** That's Matt's step, before W06:
  `python3 -m purser.admin check`.
