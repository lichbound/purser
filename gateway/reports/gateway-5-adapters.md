# Gateway step 5 report — tool adapters outside the broker

**2026-10-16.** Every tool added its interpretation to the trusted broker, so the trusted code would grow with each tool (SPEC.md §8). This step moves a tool's *rendering* into a separate, untrusted, sandboxed process. The broker keeps only what it can't hand off: deciding what's allowed, and checking the rendered result.

## Result

248 tests pass, on three consecutive full runs. 12 are new (`tests/process/test_adapters.py`).

## How it works

- **The adapter is untrusted and confined.** It runs under bubblewrap with one socket to the broker: no network, no host files. It sits outside the trusted `purser` package and doesn't import its mail code (`adapters/mail_render.py`).
- **The broker sends only what the effect may contain:** the checked request (to, cc, subject, body) and the exact attachment bytes pinned for this send. **Bcc is never sent**, because who gets a blind copy is the broker's envelope business.
- **The adapter returns rendered bytes, and nothing else.** It never chooses where anything goes; the broker delivers to its own envelope.
- **The broker reads the result back in full.** Recipients, sender, subject, exactly one body matching the request, exactly the pinned attachments byte for byte, only the expected headers, and no extra parts. Anything else is cancelled before handoff and the budget released. The same full check now also runs on the broker's own composer.
- **Rendering runs without the broker's lock,** so a slow or stuck adapter holds up only its own send. An adapter that misses its deadline is treated as broken.
- **The last authority check now runs after rendering.** A revocation that lands while an adapter is working still stops the send.

## What was tested

| Adapter behavior | Result |
|---|---|
| Honest | Delivered; Bcc only in the broker's envelope; attachment exact |
| Adds a Cc; swaps the body; adds, drops, or alters an attachment; adds a header; returns garbage | `compose_mismatch`; nothing sent; nothing held |
| Swaps the body, on the `trust_adapter` control (no read-back) | **The swapped message goes out**, showing the read-back is what catches it |
| Hangs | `prepare_failed` after its deadline; another peer is served in under 0.5s meanwhile |
| Slow, with the grant revoked mid-render | `revoked`; nothing sent; nothing held |

**Planted bugs.** Five were planted, and all five were caught:

- the adapter called while holding the lock;
- no authority check after rendering;
- the body not compared;
- attachment bytes not compared;
- unexpected headers allowed.

Catching the attachment-bytes bug needed a new misbehavior. Every earlier attachment mode changed the *number* of parts, which a simpler count would catch anyway. "Alter attachment" keeps the count and swaps the contents.

## What it does and doesn't buy

**For mail, honestly, not much code moved.** The composer is about 20 lines of the standard library. `purser/mail.py` keeps the address rules and the checks, so the trusted mail code barely shrinks. **The value is the pattern**, which now exists and is tested:

- **A heavy or third-party renderer** (PDF generation, HTML mail, a vendor's API client) can run untrusted. The broker trusts only a checker for that tool's output.
- **A compromised renderer can't leak.** It only ever receives what the send is allowed to contain, and it has no route out.
- **A compromised renderer can't redirect.** It never chooses recipients.
- **It can't silently alter content either,** for any part the checker reads back.

**What it can't do:**

- **A checker is only as good as its coverage.** For mail, every part is compared to the request. A tool whose output can't be fully checked, such as a document whose rendering is the point, needs a different argument.
- **A broken adapter costs availability.** Its sends fail until it's restarted; nothing restarts it automatically yet.
- **One adapter renders one job at a time.** No pooling.

## Next

The SPEC.md §9 list now leads with:

- approval beyond mail;
- authenticating a person's surface;
- TLS and key distribution for remote sessions;
- a person answering the reader cards.
