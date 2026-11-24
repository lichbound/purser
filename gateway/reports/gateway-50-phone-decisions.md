# Gateway step 50: deciding and acting from the phone

2026-11-24. The fourth step of [D33](../../docs/decisions.md#d33), as decided in
[D33-C3](../../docs/decisions.md#d33-c3). No schema migration and no wire protocol version change.
The live service, Tailscale, and Matt's private files and system settings were not touched. Bosun
is unchanged.

## What changed

- **Approve and Decline in the portal**, for approvals, root requests and account changes.
  `/api/decide/begin` gives the gateway's full text, its hash, and the challenge. That challenge
  is the SHA-256 of the same message the device helper signs, bound to the item, its effect, the
  text's hash and the choice. The page:
  - keeps Approve disabled until the text has been scrolled to its end;
  - refuses to sign if the text it displayed doesn't hash to the gateway's;
  - asks for this device's passkey only, with user verification.

  `/api/decide/finish` first checks that **the session's own device** signed, then runs the
  gateway's usual decision, which checks the text, the signature, use and expiry as always. A
  session alone never decides.
- **The person's own actions in the portal:**
  - revoke a root grant, a device or a share;
  - cancel a recovery;
  - confirm a pending device;
  - **stop everything**.

  Each is the existing signed `person.challenge`/`person.act`. It's begun and finished by the same
  session device and signed by its passkey. Creating shares, `pair` and `replace_key` aren't
  offered from the phone.
- **`revoke_all_roots`**, a new signed person action. Its target is the exact, sorted list of the
  person's live roots, which its text lists. It revokes only those, even if another root appears
  before it's signed.
- **Removing the last device** is allowed, and its signed text warns that adding another will need
  recovery (72 hours). Removing the device in use signs it out at the next request.
- **The page:** Approve and Decline in the detail view; Revoke on each grant; "Stop everything" on
  the Grants tab; Remove, Confirm and Cancel on the Devices tab; Revoke share on the Documents
  tab. `/api/me` gives the session's credential ID for the passkey prompt. The page was loaded in
  a browser to check that its script runs and that both its sign-in and add-a-device modes show.

New vulnerable builds:
- portal: `portal_any_device_signs`, `portal_truncated_display`;
- broker: `portal_stop_widens`.

Two switches proposed for this step weren't built:
- `portal_decide_unsigned`: a session can't decide without a signature, because the gateway's own
  decision check refuses it; the broker's existing `unsigned_approval` already covers that, and a
  test shows an unsigned finish changes nothing;
- `portal_action_other_person`: the gateway checks each action's target and signature against the
  person, so the portal can't widen it.

## Result

- **28 new tests.**
  - 27 in `tests/test_portal_decide.py`, over real HTTPS, covering:
    - approve and decline for each kind, with the mail sent after approval;
    - weak signatures, and signatures over another text or the other choice, refused;
    - another device's signature refused;
    - stop everything revoking exactly its list;
    - removing the device in use, and the last-device warning;
    - recovery cancellation;
    - the allowed actions;
    - the exact forms of `revoke_all_roots`.
  - 1 in `tests/process/test_portal_decide_service.py`, through a running service: a phone enrolled
    and subscribed gets a notice for an account the operator staged, opens it in the portal, and
    approves it with its passkey. The account is then active in the operator's listing.
- Full gateway suite: **1356 passed** in 715.64 s (1,328 before, plus 28).
- Process suite, **three consecutive times**: **341 passed** (475.77 s, 452.70 s, 455.02 s).
- **Planted bugs: 14 of 14 caught** after a clean baseline, each restored byte for byte. Five
  survived the first pass and now have tests:
  - signing "approve" for a root request whatever was chosen;
  - deciding an account change as approve whatever was chosen;
  - `revoke_all_roots` accepting roots that aren't the person's live ones;
  - accepting its target in a non-exact form;
  - the session-device check accepting an inactive or another person's device, called directly.

## Limits

- **Not on a real phone.** Software passkeys and a lab certificate only (W10).
- **The page's checks are a convenience,** not a guarantee. The scroll gate and the hash
  comparison stop a stale or hurried decision, not a compromised gateway (D33(1)).
- **No share creation or "add a device" from the phone yet;** both need forms of their own.
