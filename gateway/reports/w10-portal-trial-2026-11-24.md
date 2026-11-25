# W10: the portal on a real iPhone, 2026-11-24

Matt ran [portal-trial.md](../device/portal-trial.md) against a disposable service (`~/.purser/trial`)
with the portal on his tailnet. This records what he reported, with three screenshots from the
iPhone. It covers D33 steps 47–50 on real hardware. The live service was not involved.

## Hardware

- **Gateway:** the PC, WSL2 Ubuntu 24.04, with Tailscale and a `tailscale cert` certificate.
- **First enrolled device:** the PC, through the device helper in Edge, with a **Windows Hello**
  passkey.
- **Phone:** iPhone on **iOS 27.2.1**, Safari and the Home Screen app, with a passkey saved to
  iCloud Keychain.

## What worked

- **Windows Hello on the PC.** The helper's passkey was created and used with Windows Hello. This
  is the first time that path has been shown on this hardware; it was pending under W02.
- **Adding the iPhone (step 48).** The phone created its passkey on the portal's origin. The PC
  confirmed the pending device, and the phone then signed in.
- **Notices (step 49).** "Purser from Purser: Something is waiting for you." arrived **near
  instantly** after the operator staged an account change. It was generic, as designed.
- **Deciding (step 50).** The Waiting tab showed `account.add` asked by the operator. The detail
  showed the gateway's full signed text with Approve, Decline and Close, and the approval then
  went through. Matt reported that afterwards it all worked.

## Findings

1. **The confirmation step wasn't explained on the phone.** After creating the passkey, Matt tried
   to sign in and was refused. Only then did he see the pending device waiting on the PC.
   - The phone page said to confirm, but too quietly, with a plain "Sign in" button below.
   - **Fixed after the trial (portal page only, no gateway change):**
     - the add-device page says up front that there are two steps;
     - after the passkey is made, it says to open Devices on an enrolled device, find this device,
       check its fingerprint and confirm it, then come back;
     - the button reads "I've confirmed it: sign in";
     - a refused sign-in now says that a newly added device needs confirming first.
2. **The Waiting tab didn't refresh when the notice arrived** (third screenshot: "Nothing is
   waiting for you" under the notice). **Fixed:** the service worker now tells any open portal
   page that a notice came, without saying what, and the page asks the gateway again. The page
   also refreshes every 30 seconds while it's visible, and still on returning to it.
3. **Small, not fixed:** the account-change text mixes Python `None` with JSON `null`
   ("Current account revision: None", "Current credential: null"). It's cosmetic, but it is signed
   text, so it should read cleanly. Left for a later change in `account_changes.py`.

## Not reported

These weren't covered by Matt's report, so they stay open in W10:
- declining from the phone;
- revoking a grant or a device from the phone;
- the operator pane's Portal and Devices tabs, and "Sign everyone out";
- certificate renewal;
- a second scan of the same QR code being refused.

## Checks after the fixes

- The portal, enrollment, push, decision and operator-portal tests: **150 passed**.
- The page was loaded in a browser: its script runs, and the new add-device wording shows.
- The fixes haven't been retried on the iPhone.
