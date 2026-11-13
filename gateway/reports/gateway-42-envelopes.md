# Gateway step 42: recipient and endpoint envelopes (D31(4))

2026-11-13. Implements D31(4) with Matt's answers in [D31-C1](../../docs/decisions.md#d31-c1):
each person's envelope bounds the recipients and HTTP endpoints their signed roots
may name; it is rechecked at every use; a person with no envelope may name none.
First step of the build order in [D32](../../docs/decisions.md#d32). No live
service, private file, credential or setting was touched. Bosun is unchanged.

## What changed

**Envelopes.** `root_request_caps` in `service.json` takes an optional
`envelopes` map from person to `recipients`, `endpoints` and `public_domains`
([protocol](../protocol.md#recipient-and-endpoint-envelopes-d314-d31-c1-step-42)).
Loading canonicalizes every entry and refuses anything malformed.

**Domain patterns.** `mail.normalize_entry` accepts `@domain` as well as an
address. `mail.covers` decides coverage in one place:

- a pattern matches addresses at exactly its domain, never a subdomain;
- a pattern is covered only by the same pattern, so an address never widens to its domain.

Mail admission, approval coverage and delegation all use it.

**Public providers.** A pattern for a shared provider (`gmail.com`, `icloud.com`
and the others in `mail.PUBLIC_PROVIDERS`) under `recipients` refuses the whole
configuration. Naming the domain under `public_domains` allows it. This is my
reading of "unless the envelope names that domain explicitly": writing it in a
separate list is the explicit act, so a pattern that looks like a home domain
can't silently mean strangers. Matt may prefer another form.

**Signing.** `root.request` and `root.decide` deny a recipient or endpoint outside
the person's current envelope with `out_of_scope`, the same answer as an unowned
document. Each pattern in a request adds one plain line to the signed display.

**Every use.** Migration **8** adds `root_envelopes`, recording each root issued
from now on. For grants under those roots the current envelope is checked:

- at admission and commit of mail, plain sends and HTTP (the existing `validate` hook);
- at the final check before handoff, where a denial cancels the effect and releases its reservation;
- in `approval.decide`'s coverage check for the approver.

**Delegation.** A child's recipient entry must equal one of its parent's, or be
a canonical address under a pattern its parent holds. A child can't add a pattern.

**Interim issuance** refuses patterns: there is no envelope to authorize them.

**Clients.** `hello` advertises `recipient_envelopes`. The MCP `request_access`
schema describes `@domain` recipients. No wire operation or version changed.

**Existing tests.** Signed-mode fixtures now configure an envelope, since no
envelope means nothing. Three process tests start their web service before
writing `service.json` so the envelope can name its origin.

## Result

- Full gateway suite: **1105 passed** in 529.64 s (1,074 before, plus 31 new tests in `test_envelopes.py`).
- Process suite, **three consecutive times**: **315 passed** (335.62 s, 336.17 s, 346.58 s).
- Bosun against this gateway, disposable file profile: **339 passed** (573.61 s). Bosun uses interim
  issuance, which this step leaves unchanged apart from refusing domain patterns.
- **18 of 18 planted bugs caught** after a clean 115-test baseline (`test_envelopes.py`,
  `test_root_requests.py`, `test_object_ownership.py`), each restored byte for byte. They covered
  subdomain and parent-domain matching, the public-provider refusal, the no-envelope default,
  endpoint and HTTP-request coverage, the binding row and its lookup, the signing check, pattern
  parsing, the canonical-spelling check in delegation, the approval, mail, HTTP and plain-send
  rechecks, interim issuance, the display line and the pattern-widening check.

Each of the eight protections has its own broken build in `VULNERABILITIES`, and each test runs
the attack against both. Process tests observe effects through the receiver and the web
service's own log.

## Limits

- Envelopes are operator configuration. A person can't see or propose their own,
  and the helper page doesn't show them. Changing one needs a service restart,
  since `service.json` is read at start.
- Removing `root_request_caps` leaves signed roots with no envelope, so they can
  no longer reach any recipient or endpoint. This follows D31-C1 (no envelope,
  nothing) but stops work rather than freezing it as it was.
- Roots from interim operator issuance, and roots signed before this step (at
  most seven days), carry no binding and keep the earlier rules until they end.
- Internationalized domains are refused, as the mail grammar already refuses
  non-ASCII addresses. Punycode spellings (`xn--`) are accepted as written.
- The public-provider list is fixed in the source and is not exhaustive. It is a
  guard against the obvious mistake, not a classification of every shared domain.
- Not run on the live service or with real devices.
