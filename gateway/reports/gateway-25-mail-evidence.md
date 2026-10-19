# Gateway step 25 report: mail's receipt and evidence (D26)

**2026-10-19.** Review 65's fourth step: one typed connector with a strong receipt and status contract. Matt chose mail, the one real effect Purser performs today, and decided **D26**. Before this step, a mail server's reply was dropped once it meant "accepted". An uncertain send through a real provider could never be settled, because SMTP can't be asked whether a message arrived; it held its allowance for good.

Two facts from Matt's mailbox shaped it: iCloud keeps no Sent copy of mail submitted over SMTP, and it keeps the `Message-ID` Purser writes.

## What changed

- **The receipt.** The server's reply to the message (for example `250 2.0.0 Ok: queued as …`, up to 500 characters) is journaled as `mail_answer` beside the `accepted` outcome. `status.get` shows it.
- **The evidence copy.** When the mail config names an IMAP server, the envelope gains one recipient: the configured sender itself. It's in no header, no agent chooses it, and it doesn't count toward a grant's recipients or cap. The approval text names it: `Evidence: a copy also goes to ADDRESS`.
- **A `Message-ID` agents can't predict.** Decision IDs are sequential (`d-0001`), and agents learn theirs. With evidence on, the `Message-ID` is `<decision.R@domain>`, with `R` 32 random hex digits. It's stored with the composed message, durably, before handoff, and nothing an agent can read carries it before then.
- **Settling by evidence.** `reconcile` connects to IMAP with implicit TLS, checks the certificate, logs in, examines the folder read-only, and searches for the `Message-ID`.
  - A copy that matches what was sent settles the send `accepted`: the allowance is spent, and the outcome says `evidence: "mailbox_copy"`. To match, the From, To, Cc, Subject and Message-ID headers must each appear exactly as sent, and the body and attachments must be the same. Headers the provider adds (Received, DKIM-Signature, Return-Path) are ignored.
  - No copy, only differing copies, or no answer settles nothing. The send stays uncertain with its reservation held.
  - Mail is never resent.
- **Configuration.** Optional `imap_host`, `imap_port` (default 993) and `imap_folder` (default `INBOX`) in the mail config, with the same app-specific password. Without them, nothing changes. `device/mail_config.py` now writes iCloud's IMAP server (`imap.mail.me.com:993`).
- **The lab.** `harness/imap_service.py` is a small IMAP server over TLS. Its mailbox is whatever the test mail server accepted for the sender, plus forged messages a test injects. It can also be down, or not yet have the copy. The test mail server gained a `lose` mode: no reply, and nothing kept.

**Vulnerable switches:**
- `evidence_unchecked`: any copy with the right `Message-ID` settles the send, unread.
- `evidence_guessable`: the `Message-ID` is the decision ID alone.
- `absence_refunds`: a copy not found settles the send as failed.

## Result

- **613 tests pass** (26 new). One full run (252 s), the process tests three more times (196 each, about 177 s), and Bosun's suite once against this gateway (231).
- **New tests** (`tests/test_mail_evidence.py`, 25, and one process test):
  - the receipt;
  - the evidence copy in the envelope only;
  - no copy without IMAP;
  - the secret `Message-ID` part, absent from everything `status.get` returns;
  - a lost reply settled by the copy, examined read-only, never resent, settled once;
  - a lost message staying uncertain;
  - a copy arriving late;
  - the mailbox down, a wrong password, and a wrong certificate (no password sent);
  - a forged copy under the decision ID;
  - copies differing in body, To or Subject;
  - provider headers accepted, a repeated header refused;
  - the evidence record surviving a restart;
  - the approval text, from the broker;
  - config checks.

  The process test crashes the gateway with a send uncertain, restarts it, and checks the outcome from the mail server's log and the mailbox's own record of searches.
- **Planted bugs: 13, all caught**, after one survivor became a test: the IMAP certificate unchecked, which would send the password to anyone. Two more cases were equivalent:
  - counting repeated headers separately (the list comparison already does; the redundant check was removed);
  - falling through to the receiver's `query` after the evidence branch (the SMTP receiver always answers `None`).

## Limits

- **Acceptance, not delivery.** The copy shows the provider took the message and relayed it to the sender's own mailbox. It says nothing about the other recipients' servers.
- **Absence never settles.** A provider that drops the evidence copy, delays it past every reconcile, or files it outside the configured folder (a Mail rule, junk filtering) leaves the send uncertain, holding its allowance, as before this step.
- **Inbox clutter.** Every send leaves a copy in the sender's inbox. A Mail rule can file them, but then `imap_folder` must name where they go.
- **The mailbox is the operator's.** Anyone who can write to that mailbox, and who knows a send's `Message-ID` and content, can make an uncertain send look accepted. Before handoff that's only the gateway. Afterwards, the recipients know both, but then the message was accepted.
- **Not run against iCloud yet.** Matt's current `icloud.json` has no IMAP fields; rerunning `device/mail_config.py` adds them. The real run will confirm the copy arrives in `INBOX` with the `Message-ID` intact.
- **Bosun doesn't use it yet.** Its sender still corroborates delivery through `status.get`, which now carries the receipt too.
