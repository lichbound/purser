# Gateway step 21 report — real mail through a mail provider

**2026-10-16.** Until now every mail went to the lab's test receiver. Matt has an iCloud+ custom email domain, and iCloud's mail server accepts submissions from it. This step lets the gateway deliver real mail: it hands its already composed and checked message to a mail server over SMTP with STARTTLS. It's Purser's first real service.

## What changed

- **`purser/smtp.py` hands each composed message to a mail server.** It replaces the lab receiver when the gateway starts with `--smtp-config FILE`.
  - **Encryption is required:** STARTTLS, with the server's certificate checked. A server that offers no encryption gets no login at all, so the password never travels in the clear.
  - **Everything before the message goes out:** connecting, TLS, login, sender, recipients, and `DATA`. If anything fails there, nothing was sent, so the outcome is `failed` and the budget is returned.
  - **Under the broker's lock**, coupled to the final check: sending the message itself.
  - **Afterwards, without the lock:** waiting for the server's reply.

    | The server replies | Outcome |
    |---|---|
    | 250 | `accepted` |
    | A refusal | `failed` |
    | Nothing | `uncertain`; the budget stays spent, because the server may have taken it |

    Mail can't be asked "did you get message X?", so an uncertain mail stays uncertain.
  - **Plain sends** (`dispatch.send`) aren't mail and are refused.
- **A configurable sender.** The mail tool's `From` used to be a fixed lab address. It now comes from the config, because a real provider accepts only its account's own addresses. `Message-ID` uses the sender's domain instead of `gateway.invalid`. The read-back check compares against the configured sender.
- **The config file** holds the server, port, sign-in name, app-specific password, sender, and optionally the demo's recipient. The gateway refuses it unless it's readable only by its owner. It's created by `device/mail_config.py`, which reads the password without echo. **The password was never seen by Claude**: Matt types it into that script.
- **The demo,** `device/mail_demo.py`, shows the sender and recipient and asks Matt to type `send`. A sandboxed agent, whose grant allows one mail to that one address, sends it. The demo then shows a second mail refused for budget and a mail to anyone else refused as out of scope. Neither reaches the mail server.

## Result

- **536 tests pass** on three consecutive full runs; 12 are new. They run against a local test mail server (`harness/smtp_service.py`) that requires STARTTLS and a login, and can refuse recipients, refuse the message, drop its reply, or offer no encryption.
- **9 planted bugs, all caught:**
  - **Credentials and TLS:** logging in without encryption when none is offered; the server certificate unchecked; a config others can read accepted.
  - **Outcomes:** a lost reply refunded as a failure; a refused recipient ignored; a refused message counted as accepted.
  - **The message:** no dot-stuffing; the configured sender ignored; `Message-ID` ignoring the sender's domain.
- **The demo was rehearsed** against the local server. Answering `no` sends nothing. Answering `send` sends exactly one message from the configured sender to the configured inbox, then shows `budget_exhausted` and `out_of_scope`. The password appears nowhere in the output.

## The first real send

**2026-10-16: Matt ran `device/mail_demo.py`, and the mail arrived** in his inbox, from his iCloud+ custom-domain address, through iCloud's mail server. A sandboxed agent sent it under a grant for one message to one address, without ever seeing the mail password.

## Limits

- **Uncertain stays uncertain.** Checking the account's Sent folder over IMAP could settle it; that isn't built.
- **The sandboxed mail adapter** still renders with the lab sender. With real mail configured, its output would fail the read-back check and be cancelled, which is safe. Passing the sender to the adapter is a small follow-up.
- **The password is stored in plain text** in a file only Matt can read, as HTTP credentials are. A secrets manager or an encrypted store is later work.
- **The mail server holds the broker's lock** while it connects, starts TLS, and logs in: about a second, bounded by a 30-second timeout.
