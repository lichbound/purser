# Gateway step 9 report — the person's key as a passkey on their own device

**2026-10-16.** Step 8 assumed the person's device holds their key and shows what it signs. This step puts the key on a real device, Matt's Mac, as a **passkey**: approving asks for Touch ID, and the private key stays on the device. Everything except the Touch ID moment itself is tested here, with a software passkey standing in.

## Result

**319 tests pass,** on three consecutive full runs, plus a fourth after the last assertion was added. 29 are new. **15 planted bugs were each caught.** The demo ran end to end with the software passkey: an approval, then a decline. The Windows forwarder was checked over TLS 1.3 on this PC; the certificate it passed through matched the gateway's fingerprint.

**Run on real hardware:** Matt paired his Mac (macOS 14+, Touch ID), approved the agent's mail with Touch ID, and the mail was sent. The first attempt failed at the TLS handshake: the Mac's Python used LibreSSL without TLS 1.3. The helper now says so plainly, and [device/README.md](../device/README.md) says which Python to use.

## 1. A passkey decision

A passkey signs with ECDSA P-256 inside the device, after the person's fingerprint. The gateway sets its challenge to the **SHA-256 of the same approval message** an Ed25519 key would sign: the approval, the operation, the effect's fingerprint, the fingerprint of the text shown, and the outcome. So everything step 8 bound is still bound. The gateway (`purser/webauthn.py`) accepts an assertion only if all of these hold:

| Check | Refuses |
|---|---|
| Type is `webauthn.get` | A passkey *creation* replayed as a decision |
| Challenge equals the decision's | An assertion for another approval, or for the other outcome |
| Origin is the enrolled page (`http://localhost:8790`) | A signature obtained by another web page |
| Relying party is `localhost` | A signature for another site |
| User present and **user verified** | A signature without the fingerprint (or device passcode) |
| Signature with the enrolled public key | Another device's passkey; a person's old Ed25519 signature |

A person enrolled with a passkey can decide only with that passkey.

## 2. Pairing a device

The gateway's operator opens a **pairing window** for one person (`pair.open`). It gives a 10-character code from an alphabet without look-alikes (no 0/O or 1/I) and the gateway's certificate fingerprint. On the device, the helper:

1. shows the fingerprint for the person to compare, and pins that certificate;
2. creates a passkey through a page on `localhost` (Touch ID);
3. makes a session key;
4. sends both, with the code, over TLS.

The gateway registers the session key and the passkey for that person, and returns their handles.

| Test | Result |
|---|---|
| Right code | Paired; case and the dash don't matter |
| Wrong code | `wrong_code`; the right one still works |
| Five wrong codes | The window closes |
| A code used twice | The second is `no_pairing_window` |
| After expiry, or with no window open | `no_pairing_window` |
| A new window | The old code stops working |
| Another site or origin, a short session key, an unreadable public key | `malformed`, and **the code isn't used up**, since everything is checked before the code |
| Another key speaking as the paired person | `bad_proof` |
| The device pointed at an impostor gateway | The certificate check fails |

The code is stored only as a hash and compared in constant time.

## 3. The device helper

`device/purser_person.py` is one file. It needs only Python and `cryptography`. Its approvals page is served only on `127.0.0.1` and lists what's waiting (`approval.pending`, new: the pending, unexpired approvals requested under that person's grants; agents are refused). It shows the gateway's exact description, and signs a decision about **that text**: the device computes the challenge from what it displayed, not from anything the page sends back. The tests drive the real helper, with the software passkey in place of the browser.

## 4. The demo

The demo is `device/demo_gateway.py` (WSL), `device/forward.ps1` (Windows; there's no Python on Windows, so the forwarder is PowerShell), and the helper (Mac). Matt delegates to a sandboxed agent that may mail the accountant. The agent asks to mail the boss and waits. After Touch ID:

- on **approve**, the mail is sent, and reusing the approval for a different body is `approval_mismatch`;
- on **decline**, the agent's send is `not_approved` and nothing reaches the receiver.

## Planted bugs

All 15 were caught:

- **The assertion check** skipping, in turn: user verification, user presence, the origin, the relying party, the assertion type, and the challenge.
- **Pairing:**
  - unlimited code attempts;
  - a reusable code;
  - no expiry;
  - any site accepted;
  - the session key not registered.
- **The pending list:**
  - showing other people's approvals;
  - giving agents a queue.
- **The helper:**
  - always signing "approve";
  - trusting any gateway certificate.

## Limits

- **Touch ID ran once, by hand.** The browser half of the helper (`navigator.credentials`) has no automated test; the software passkey covers everything after it.
- **"On the device" depends on the browser.** A passkey made in Safari, or in Chrome using the Mac's passwords, may sync through iCloud Keychain to Matt's other Apple devices. It's end-to-end encrypted and still asks for biometrics, but it isn't bound to one piece of hardware. A security key, or a device-bound credential, would be.
- **The display is the helper's page.** It shows the gateway's text, but malware on the Mac could change what the page shows and then ask for Touch ID. Touch ID proves the person was there, not what they saw. Trusted display (note 30) is still open.
- **Pairing is trust on first use.** The person compares a fingerprint by eye. The code proves the device belongs to someone the operator handed it to, nothing more. Who may open a pairing window, and recovery after a lost device, remain the D8 question.
- **The session key is a file** (`~/.purser-person.json`, owner-only). It lets the device list and fetch approvals; it can't decide anything without the passkey.
