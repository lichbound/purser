# Bosun slice 10: signed setup and renewal

**2026-11-24.** The first slice of the golden path, [D34](../../docs/decisions.md#d34). It closes
the Bosun side of [W05 and X01](../../STATUS.md#bosun--purser-integration-requests). All code is
under `Orchestrator/`, and Bosun still imports no Purser code. No gateway change: Bosun uses
`root.request` and `root.status` as an ordinary client. No live service, identity, credential or
system setting was touched.

## Delivered

- **`bosun.signed`, a new setup for a person-signed service.** Interim `service_setup` is
  unchanged, per D34(7). It:
  - refuses an interim service;
  - checks the person's zero-operation invitation names this service's certificate;
  - adds the documents as the person's own (D31);
  - enrolls the coordinator with its own key, saved before enrolling;
  - **asks for its exact scope** (documents, recipients, model endpoint if any, budget,
    lifetime);
  - waits for the person to approve on their phone or helper.

  It **adopts only an approval that names this coordinator, this person and exactly the scope
  the gateway recorded for the request**, with an active grant. The operator issues nothing.
  Setup is rerunnable: it resumes from `setup.json`, and a lost reply is retried under the same
  operation ID, so the gateway replays rather than making a second request.
- **Renewal between runs.** Before reserving a new run, the scheduler checks the coordinator's
  root. Under 24 hours left (or expired), it asks again with **the same scope**, recorded in
  `authority.json`, and adopts the approval. While a renewal is waiting, the scheduler reserves
  nothing and reports `waiting_for_authority` with the reason. A declined or lapsed request
  becomes a new attempt at the next tick. Renewal never happens under an unfinished run.
- **`authority.json`** (mode 0600, schema 1) beside `coordinator.json` holds the person, the exact
  scope, the current request and grant, and any renewal in progress. `coordinator.json` keeps its
  existing format, so workers, runs and the schedule fingerprint are unchanged.

New vulnerable controls in `bosun.signed`:
- `adopt_unchecked`;
- `renew_while_running`;
- `renew_new_idem`;
- `invitation_pin_unchecked`.

## Tests

`tests/test_bosun_signed.py` runs against a **real signed-mode Purser service**: the existing
service fixture with `root_request_caps` and an envelope. Matt is stood in for by Purser's
standalone device helper (`gateway/device/purser_person.py`, a single file, not the `purser`
package) with a software passkey, in `tests/person_device.py`. It pairs, signs his own derive
root, makes the zero-operation invitation, and approves or declines.

The 18 tests cover:
- signed setup that asks, adopts and then **runs a whole report**, with its mail logged by the
  SMTP provider; the operator journal shows no operator-issued root;
- refusing an interim service;
- refusing an invitation from another gateway (and accepting it on `invitation_pin_unchecked`);
- a declined request adopting nothing;
- rerunning setup three times making one request;
- adopting only the exact request (on `adopt_unchecked`, a wider approved request is adopted);
- a lost reply asking once (on `renew_new_idem`, twice);
- renewal asking for the identical scope and swapping the root;
- no renewal under an unfinished run (on `renew_while_running`, one is asked);
- the scheduler waiting for an unapproved renewal, reserving nothing, then running once it's
  approved;
- a declined renewal becoming attempt 2;
- an interim coordinator left alone;
- an approval the person revoked before adoption not being adopted;
- a revoked root being renewed even with days left.

- **Full Bosun suite** against the current gateway (disposable file profile): **357 passed** in
  815.33 s (339 before, plus 18).
- **The signed and standing-service tests** (`test_bosun_signed.py`, `test_bosun_slice8.py`),
  **three consecutive times**: **43 passed** (220.28 s, 227.74 s, 240.19 s).
- **12 of 13 planted bugs caught** after a clean baseline, each restored byte for byte. Two
  survived the first pass and now have tests: adopting an approval whose root was revoked
  before adoption, and counting a revoked root's remaining days as time left. One remains, and
  is **equivalent**: dropping the check that the approval names this coordinator as requester.
  The gateway returns a request's status, and its handle, only to that requester.
- Gateway untouched: no gateway file changed; only `docs/decisions.md` (D34) and the shared
  STATUS/README.

## Limits

- **The person is a software passkey here.** On the real phone, Bosun's request is approved in
  the portal (D33); W10's trial showed that path works for other requests.
- **Each approval must come within the request's five minutes.** Setup and renewal wait up to
  280 seconds; past that, they say so and ask again next time.
- **Typed Gemini is slice 11.** Until then, under a signed root a model endpoint is raw HTTP,
  which Purser refuses for endpoints a typed operation covers (D32-C2). Signed setup with a
  model therefore waits for slice 11.
