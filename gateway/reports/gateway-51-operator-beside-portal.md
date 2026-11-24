# Gateway step 51: the operator beside the portal

2026-11-24. The last step of [D33](../../docs/decisions.md#d33). It reads D33(4)'s "operator tab"
as decided in [D33-C4](../../docs/decisions.md#d33-c4): two doors, one look. No schema migration and
no wire protocol version change. The live service, Tailscale, and Matt's private files and system
settings were not touched. Bosun is unchanged.

## What changed

- **The operator pane stays its own page.** It is still `purser-admin pane`, on 127.0.0.1 only,
  with the token link and no cookie. It still checks Host, Origin and its header, and reads only
  through the owner-only operator socket. The portal never shows operator controls and never links
  to the pane; a test reads the portal's page files to check.
- **New read-only operator-socket views:**
  - `view.portal`: the portal's origin and port; who is signed in, on which device, for how long
    and idle how long; notice counts and subscriptions by person and device with the push host
    only. Never a token, its hash, or an endpoint.
  - `view.devices`: every person's devices with their status (active, pending, expired,
    discarded, retired, revoked), kind, who added them, and whether they're on the portal or the
    helper. Never a key or a credential ID.
- **One new stop:** `portal.signout` ends every portal session, or one person's, and is journaled
  as an operator action. The pane's "Sign everyone out" and per-person buttons need a typed
  `sign out`. It only ends sessions; people sign in again with their passkeys.
- **The pane's look:** two new tabs, Devices and Portal, with a link to the portal. Its shapes
  follow the portal's (rounded cards, tables and buttons); its palette already matched. The page
  script was loaded in a browser to check it runs.

New vulnerable builds:
- service: `pane_shows_session_tokens`, `pane_shows_push_endpoints`, `pane_shows_device_keys`;
- pane: `pane_signout_unconfirmed`.

## Result

- **12 new tests.**
  - 3 in `tests/test_operator_devices.py`: the device statuses as the person would see them, a
    revocation shown even on the build that only remembers it, and no key or credential ID.
  - 9 in `tests/process/test_operator_portal.py`, against a running service:
    1. a phone signed in and subscribed shows in `view.portal` and `view.devices`;
    2. a scan of every operator view and the journal finds no token, token hash, endpoint,
       credential ID or key, and finds each on its broken build;
    3. the pane's own sign-in, tabs and button sign the phone out of the portal, refusing a
       forged origin;
    4. the typed confirmation is required except on the broken pane;
    5. a person-only sign-out leaves others signed in;
    6. each sign-out is journaled;
    7. signing in again works afterwards;
    8. a service without a portal says so;
    9. the portal's page files never name the pane's controls or link to it.
- Full gateway suite: **1368 passed** in 670.15 s (1,356 before, plus 12).
- Process suite, **three consecutive times**: **350 passed** (418.45 s, 418.09 s, 418.43 s).
- **Planted bugs: 12 of 12 caught** after a clean baseline, each restored byte for byte. Two
  survived the first pass (the `expired` and `revoked` statuses in the devices view) and are now
  caught by `test_operator_devices.py`.

## Limits

- **The pane and the portal are separate pages, not one** (D33-C4(1)). That keeps D28's operator
  boundary physically apart.
- **Signing out isn't revocation.** A person signed out can sign straight back in. Only the person
  removes a device, from one of their enrolled devices (D20). The operator's stops remain revoking
  root grants and agent sessions; in service mode `human.revoke` is a test-only operation.
