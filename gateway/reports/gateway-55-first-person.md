# Gateway step 55: a person's first device in the portal

2026-11-25. The second deployment step of [D35](../../docs/decisions.md#d35), D35(3): the first
person is onboarded in the portal from a one-time operator link, within D20. Matt accepted the
five recommendations of the proposal (C1–C5 below). No schema or wire change; four
operator-socket operations, one portal action and one portal view are new. The live service,
its state and Matt's private files were not touched.

## What it does

**`purser-admin person add NAME`** (C2) is how the operator gives someone their first key:

1. It opens a **portal-only** pairing window (300 s) and prints `ORIGIN/#enroll=CODE`, with a
   QR code of it drawn in the terminal. The code rides in the fragment, which a browser never
   sends to a server. Only the portal's enroll page can use the code: the helper's pairing frame,
   which enrolls a first key at once, refuses it as a wrong code.
2. The person opens the link on their phone and makes a passkey there. The phone shows the new
   key's fingerprint, computed on the phone from its own public key.
3. **The key waits for the operator** (C1). `person add` sees it arrive, prints its fingerprint
   and asks "Same on the phone? [y/N]". Yes makes it active; anything else discards it. For
   someone invited from afar, the fingerprint is read out over a call.

Before this step the link alone enrolled the key, so anyone who saw it in its five minutes
could enroll as that person. Now the operator's yes to a fingerprint is the act that enrolls a
first key, which is what D20 lets the operator do.

- `person add` **refuses anyone who has ever had an active key** (`already_enrolled`) and starts
  nothing. A new key for them is recovery, which `pair open` starts on purpose.
- It asks only about **a key made with its own link**. A key still waiting from an earlier link
  is never offered.
- **A key never confirmed is no key.** A device that was only pending, or discarded, doesn't make
  its person "enrolled", so declining or letting a first key lapse leaves `person add` usable.
  This was a gap the first test run found: a declined key stayed pending and the next
  `person add` offered it again. Now no discards it at once, and each run ignores older keys.
- `person pending`, `person confirm NAME DEVICE FINGERPRINT` and `person decline` are the same
  steps by hand, for when the terminal was closed.
- The same rule covers a key made in the portal with a `pair open` code: a first key from the
  portal is always pending until the operator confirms it. The helper's own pairing is
  unchanged: it runs on the operator's machine and pins the gateway's certificate.
- `init`'s next steps now say `person add` when a portal is configured.

**Add a device, in the portal** (C3). Under Devices, "Add a device" is the person's `pair` action,
signed with the session's own passkey. Only after that signature does the portal open a 600 s
window and show a QR code and link for a phone, and the code for the helper on a computer. What
either adds is pending until the person confirms its fingerprint on an enrolled device (D33-C1).
A phone can now be the first device and add the next, with no helper.

**Getting started** (C4). `GET /api/start` is the signed-in person's own checklist, shown above
what's waiting until the first four items are done:
- their devices, with a nudge to add a second (a lost only device means a 72-hour recovery);
- notices on this device;
- their envelope, read-only: who their agents may reach, or "ask your operator";
- account changes waiting for their signature;
- "Connect an agent", marked as coming in step 56.

It never blocks anything.

**The QR encoder** (C5) is copied into `purser/qr.py`, so the device helper stays one standalone
file. A test checks that the two copies give identical codes for every length up to the limit,
and that the terminal rendering decodes back to exactly the matrix. The helper's copy is the one
checked with `zbarimg` (step 48).

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `first_key_unconfirmed` (broker) | a first key made in the portal waits for the operator | the phone signs in with no yes |
| `first_key_any_fingerprint` (broker) | confirming needs the key's own fingerprint | a wrong fingerprint confirms the key |
| `portal_pair_unsigned` (portal) | "Add a device" opens a window only on a signature | `action/begin` alone hands out a working code |

Existing switches cover the rest: `enroll_without_existing_device` (a device added from the
portal's window is active at once) and `portal_other_persons_view` (the checklist taken from
`?person=`), both run against the new paths.

## Result

- **45 model tests** in `tests/test_first_key.py` (11) and `tests/test_qr_copy.py` (34).
  - First keys: confirmation, wrong fingerprints in five forms, a lapsed key, a declined key.
  - Recovery once a key is active.
  - Only keys from the operator's window, and never another person's.
  - The helper unchanged.
  - Both switches.
- **16 process tests** in `tests/process/test_first_person.py`, against a real service with
  `purser-admin` as its own process and software passkeys:
  - **Full path:** the printed link and terminal QR code; the phone's enroll answer; no sign-in
    before the yes; the fingerprint asked is the phone's; sign-in after it; the journal entry.
  - **No, then again:** "no" discards the key, and `person add` works again.
  - **Only its own link's key:** a key still waiting from an earlier link is never offered.
  - **Refusals:** a wrong fingerprint refused; an enrolled person refused with no recovery
    started; the code refused by the helper's frame; no portal.
  - **Add a device:** from the portal, end to end, with the QR code checked.
  - **Checklist:** the person's own, and never another's.
  - Each switch against the real build.
- Two existing tests changed with the behavior: `pair` is now a portal action, and `init`'s next
  step names `person add`.
- Full gateway suite: **1481 passed** in 737.01 s (1,420 before, plus 61).
- Process suite, **three consecutive times**: **394 passed** (482.46 s, 470.79 s, 461.33 s).
- **20 of 20 planted bugs caught** after a clean baseline, each restored byte for byte. They were
  aimed at:
  - the pending rule and the "enrolled" query;
  - the fingerprint, recovery and operator-window checks;
  - the decline;
  - the portal-only check;
  - the enrolled refusal;
  - `person add`'s own-link filter, decline and yes;
  - the portal's pair, enroll and checklist paths;
  - the link's fragment;
  - the QR encoder and its terminal rendering.
- The page's script was loaded in a browser. It parses with no console errors, and the checklist
  and the "Add a device" QR dialog render. No test drives the page's own JavaScript.

## Limits

- **Not yet on a real phone or a fresh machine.** That's W10's phone checks and the VM golden
  path (slice 12).
- **A recovery past its wait still enrolls at once from the portal,** as before. It already
  waited 72 hours, which any device can cancel. Only first keys gained the operator's check.
- **The operator compares fingerprints by eye** (16 hex digits). For a remote person, that
  comparison happens over a call, which is as strong as the call.
- **The terminal QR code assumes a dark background and UTF-8.** Without UTF-8 it prints the link
  only.
