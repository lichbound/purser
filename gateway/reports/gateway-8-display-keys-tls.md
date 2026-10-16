# Gateway step 8 report — what the person sees, their key over time, and TLS

**2026-10-16.** Four limits named in [step 7](gateway-7-signed-approvals.md) and SPEC.md §9, addressed together. The fifth open item, a person answering note 44's reader cards, needs a person.

## Result

290 tests pass, on three consecutive full runs. 15 are new. Eight planted bugs were each caught.

## 1. What the person sees is part of what they sign

The gateway now writes **one exact description** of every approval (`purser/display.py`). For mail, that's every recipient (To, Cc, and Bcc), the subject, the attachments with versions, the body, and who asked. `approval.show` returns it. The person's device signs a fingerprint of the text it **displayed**, alongside the approval ID, the operation, the effect's fingerprint, and the outcome. The gateway accepts the decision only if that display fingerprint matches its own description of the recorded request.

**What this stops:** a compromised surface showing the person a softened description, such as "To: the accountant" for a mail that really goes to the boss. The person's device signs the description it showed, and the gateway refuses it (`display_mismatch`). On the `unbound_display` control, which trusts whatever the surface says it showed, **the mail goes to the boss.**

**What it still assumes:** the device that holds the key really displays what it signs. That's what hardware security keys and secure confirmation screens provide. Software can't establish it, and this step doesn't pretend to.

## 2. Diffs for document changes

An approved write is now shown as a **line-by-line diff** against the version it replaces, when both versions are text under 20,000 bytes. Binary or larger changes fall back to the partial preview, and the description says how much is shown and gives the fingerprint of the whole.

## 3. A person's key over time

| Event | Effect |
|---|---|
| **Rotation** (routine) | The new key replaces the old one. The old key's signatures are refused. Approvals already decided stay valid |
| **Revocation** (lost or stolen) | Decisions stop until a new key is enrolled. Approvals that person granted **but that haven't been used are voided**, because a thief could have made them. What already happened stays on the record |

Revoking one person's key doesn't touch other people's approvals.

## 4. TLS for remote agents

The gateway serves TLS 1.3 on its remote port, and clients **pin** the gateway's certificate.

| Test | Result |
|---|---|
| A relay in the middle records every byte | With TLS, none of the handle, the document text, the operation names, or the session name appears in it. On the plaintext control, all of them do |
| A plaintext client connects to the TLS gateway | Fails |
| A client is pointed at an impostor gateway (a different certificate) | The certificate check fails |
| A TLS client without the session key | Still `bad_proof`. Encryption hides traffic; the session proof still decides who's speaking |

TLS sockets can't peek, so the connection code now waits for the socket to become readable. That works for both kinds of connection, and the full suite confirms nothing else changed.

## Planted bugs

All eight were caught:

- the signature checked against the surface's own description;
- the description leaving out Bcc;
- writes shown without a diff;
- partial previews not marked;
- revocation leaving unused approvals valid;
- rotation keeping the old key;
- the gateway ignoring its TLS configuration;
- the client not verifying the gateway's certificate.

## Limits

- **Trusted display is assumed, not built** (above).
- **Key enrollment and revocation are trusted control-channel actions.** Who may enroll or revoke a person's key, and how a person proves it's them after losing their device, is the recovery question (D8), still at the design level.
- **Certificates are self-signed and pinned.** There's no certificate authority, expiry handling, or renewal; the lab issues one-day certificates.
- **TLS protects the remote channel only.** Local peers still use socket pairs on one machine, where the operating system's isolation is the protection.
