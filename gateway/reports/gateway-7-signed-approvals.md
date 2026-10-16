# Gateway step 7 report — signed approvals

**2026-10-16.** Until this step, "this peer is a person" was only a registration. Whatever controlled that connection could approve anything the person could: malware on the person's machine, a misconfigured launcher, or an agent wrongly registered as a person. Now every decision must be **signed by the person's own key**, held on their device like a passkey.

## Result

275 tests pass, on three consecutive full runs. 11 are new, and the existing approval tests now sign their decisions.

## How it works

- **Registration.** A person's surface is registered with the person's Ed25519 public key (`human.register {peer, public_key}`).
- **The person signs exactly what the gateway recorded.** `approval.show` returns the effect's fingerprint along with the preview. The person's device signs:

  ```
  purser-approval-v1\n["<approval id>","<operation>","<fingerprint>","approve"|"decline"]
  ```

  The fields are a JSON array, so no recipient or object name can run into the next field.
- **The gateway checks before deciding.** It verifies the signature against that person's key before changing anything. A missing, forged, or reused signature is `bad_signature`, and the approval stays pending.
- **A person registered without a key can look but not decide.**

## What a signature binds

| Attempt | Result |
|---|---|
| Decide with no signature, a random key, or another person's key | `bad_signature`; still pending |
| Reuse one approval's signature on an identical second request | `bad_signature` (the approval ID is signed) |
| Turn a signed "decline" into "approve" | `bad_signature` (the outcome is signed) |
| Sign a different fingerprint from the one recorded | `bad_signature` (the effect is signed) |
| A compromised surface approves without the key | `bad_signature`; on the `unsigned_approval` control, **the mail goes out** |
| The delegating agent approves | Refused at two layers (not a person, and no person's key); only with **both** controls off does it get through |

**Planted bugs.** Five were planted, and all five were caught:

- a missing signature accepted;
- the outcome not signed;
- the approval ID not signed;
- the effect not signed;
- any registered person's key accepted.

Catching the "approval ID not signed" bug needed a test change. The reuse test had used two requests with *different* content, so their fingerprints already differed. It now uses identical requests, so only the approval ID tells them apart.

## What this does and doesn't establish

**Established:** an approval now needs the person's private key, not just control of a connection. A decision is bound to one approval, one outcome, and the exact effect the gateway recorded. A surface that's compromised but lacks the key can see requests and do nothing more.

**Not established:**

- **That the person saw what they signed.** If the device that holds the key *displays* something different from what it signs, the signature means nothing. This is note 30's trusted-display problem, and it's the remaining gap. A real deployment would keep the key in hardware that shows the request itself, the way a hardware security key or a phone's secure confirmation screen does.
- **Key management.** Enrollment, loss, rotation, and revocation of a person's key are untouched. Today the harness generates and registers it.
- **Previews of large content are still partial,** and a person signing a partial view is signing on trust in the fingerprint.
