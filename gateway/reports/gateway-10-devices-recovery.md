# Gateway step 10 report — a person's devices, kept and recovered

**2026-10-16.** Step 9 put a person's key on their own device. That left two gaps:

- **Identity lived in memory.** People, their keys, and remote session keys were held only in memory. A gateway restart forgot every paired device, and a revocation along with it.
- **Only the operator could add a key.** Whoever held the control channel could give anyone a new key at once.

This step keeps identity in the database and puts a person's devices in the person's own hands. Matt chose the recovery rule (D20): **the operator plus a 72-hour wait that any of the person's devices can cancel.**

## Result

- **351 tests pass** on three consecutive full runs; 32 are new.
- **18 planted bugs were each caught**, and three new vulnerable builds each let their attack through.
- **The Mac demo still runs end to end** with the software passkey, now with a recovery stage at the end.

## 1. Kept across restarts

People, devices, and remote session keys are now in the gateway's SQLite database, alongside grants and approvals. Each device has its own ID (`d-1`, `d-2`, …), its own key, and, if it's a paired device, its own session key.

| Test | Result |
|---|---|
| The gateway process is killed and restarted | The paired Mac reconnects, lists what's waiting, and approves; the mail goes |
| A remote agent's session after a restart | Still works |
| A device removed before a restart | Still removed after it. On the `forget_revocations` control (revocations kept only in memory), **the thief's key decides again after the restart** |
| A recovery halfway through its wait at a restart | Resumes with the time already elapsed; the wait doesn't start over |

## 2. A person's own devices

A person changes their devices by signing an action on a device they already have, with the same key that signs approvals (Touch ID for a passkey). The gateway issues a single-use nonce, valid for 5 minutes. The device signs the person, the nonce, the action, and its target.

| Action | Effect |
|---|---|
| **Add a device** | The device that asked gets a pairing code; no operator, no wait |
| **Remove a device** | It stops at once: its open connection is closed, its session key no longer speaks for the person, its key no longer decides, and approvals it gave that haven't been used are voided. Approvals from the person's other devices stand |
| **Replace a key** | The signing device is retired and the new key added; decided approvals stay valid. Rotation used to be an operator command, and is now this |
| **Cancel a recovery** | It ends, and its pairing window closes if one is open |

| Test | Result |
|---|---|
| The Mac adds a phone | The phone pairs with the Mac's code, is listed as added by the Mac, and approves |
| The Mac removes a stolen phone | The phone's connection closes, its reconnect is `bad_proof`, and its one unused approval is void; the Mac's pending request is untouched, and stays that way after a restart |
| A signature for another action, another target, or another person | `bad_signature` |
| The same nonce twice; after 5 minutes | `action_used`; `action_expired` |
| An add-device authorization from a device removed since | `device_revoked` |
| Agents, or another person's nonce | `not_a_person`; `unknown_action` |
| A stolen session key alone, without the person's key | Can't act (`bad_signature`). On the `unsigned_person_action` control, **it pairs the attacker's device as Matt's** |

## 3. Recovery (D20)

| Case | What the operator gets |
|---|---|
| A person's **first** key | A pairing code at once, as before |
| A person who **has ever had** a key, even if all are revoked | No code. A recovery starts and waits **72 hours** of elapsed time. The person's devices see it on their approvals page and can cancel it |
| After the wait | A pairing code, usable for 24 hours |
| On an uncertain clock | Nothing opens until the clock is trusted again |

| Test | Result |
|---|---|
| The operator registers a second key directly | Refused: `recovery_required`. On the `no_recovery_wait` control, **a key from the operator's console approves Matt's mail** |
| Revoking every key, then enrolling | Still recovery; revoking doesn't reset a person to "first key" |
| Before the wait, at 71h59m, and at 72h | Waiting, waiting with 60 seconds left, then ready |
| The Mac cancels | The cancelled recovery can never enroll; a new request starts a new 72-hour wait |
| Cancelled after it was ready, with the window open | The window closes; even if a code was already handed out, the enrollment is refused (`recovery_closed`) |
| Used once | A second enrollment under it is `recovery_closed` |

## Planted bugs

All 18 were caught:

- **Recovery:**
  - the operator enrolling anyone at once;
  - enrolling before the wait;
  - a cancelled or used recovery still enrolling;
  - a ready recovery never lapsing;
  - two ways of ignoring an uncertain clock.
- **Signed actions:**
  - a nonce reusable;
  - a nonce never expiring;
  - another person's nonce accepted;
  - agents listing devices.
- **Devices:**
  - revoked devices still active;
  - a removed device's session key still speaking;
  - a removed device's pairing authorization still enrolling;
  - removal voiding nothing;
  - a replaced key still working;
  - a removed device's connection left open;
  - a cancel leaving the pairing window open;
  - only the first device's session key accepted.

## Changes to existing behavior

- **The operator's `human.rotate` command is gone.** Rotation is now a signed action by the person. `human.register` enrolls only a first key.
- **`pair.open` for an enrolled person starts a recovery** instead of returning a code.
- **One connection speaks for one device.** A connection whose requests switch between two of a person's devices is `session_mismatch`.

## Limits

- **The wait only helps if the person hears about it.** Devices learn of a recovery when they next check in (the page polls every few seconds while open). A person whose devices are all off, lost, or unattended for 72 hours won't know. Real deployments would also notify the person through another channel, such as email. That's left open.
- **The operator can still deny service.** They can revoke a person's devices at once, which is the safe direction, and stop approvals until recovery completes. They can't take over within 72 hours if the person is paying attention.
- **The gateway's clock is virtual in this prototype**, advanced by the harness. The 72 hours is real elapsed time only once the gateway has a trustworthy elapsed-time source (D7), which this step assumes.
- **A device's actions are signed, but what it displays isn't attested**, the same as for approvals (step 9). Malware on a device could show "Cancel the recovery" and sign "Add a device". The action's name and target are in the signed message, so the device at least can't be tricked by the gateway.
- **The new device pages haven't run in a real browser.** They use the same browser call as approving, which Matt has run with Touch ID.
