# Gateway step 49: Web Push notices

2026-11-24. The third step of [D33](../../docs/decisions.md#d33), as decided in
[D33-C2](../../docs/decisions.md#d33-c2). Migration 13 (schema **13**); no wire protocol
version change. The live service, Tailscale, and Matt's private files and system settings
were not touched. Bosun is unchanged.

## What changed

- **`purser/push.py`**, with no new dependency:
  - RFC 8291 message encryption (aes128gcm, one record) and RFC 8292 VAPID signing (ES256 JWT,
    `aud` the endpoint's origin, `sub` the portal origin by default);
  - the endpoint allowlist;
  - the `Notifier` that sends.
- **Subscribing.** A signed-in device sees "Notices on this device" in the portal's Devices tab.
  It registers `/sw.js`, asks for permission, subscribes with the gateway's VAPID key, and posts
  the subscription (`/api/push/subscribe`). The gateway accepts an endpoint only over HTTPS to
  Apple, Google, Mozilla or Microsoft push hosts on port 443, never an address, and checks the
  keys. There is one subscription per device, in a new table (migration 13). Subscribing and
  unsubscribing are journaled, with the host but never the endpoint. On a browser without push
  (an iPhone not opened from the Home Screen), the panel says how to add Purser to the Home Screen.
- **The VAPID key** is generated once and sealed in the Locker as `push:vapid`. If the Locker is
  locked, notices are reported unavailable.
- **Sending.** Every 5 seconds the service looks at what waits for each subscribed person:
  approvals under their live roots, root requests, account changes, and recoveries. It reuses
  the portal's own view, outside the broker lock. A device gets one of two fixed texts, padded
  to one length: "something is waiting" (at most every 2 minutes, never twice for the same
  items), or "a recovery is waiting" (when one starts, then every 6 hours, with `Urgency: high`).
  After a restart, anything still waiting is notified once.
- **Answers.**
  - 2xx: sent.
  - 404 or 410: the subscription ends.
  - 5xx, 429 or no answer: tried 3 times with backoff, then counted as failed.
  - Anything else, a redirect included: a failure that isn't retried or followed.

  `status` reports `sent`, `failed`, `dropped` and `subscriptions`; sends aren't journaled one by
  one.
- **Subscriptions end with their device.** A revoked, retired or discarded device's subscription
  is removed at the next pass and never sent to.
- **The service worker** shows the notice and opens the portal. It holds no session. The CSP
  gains `worker-src 'self'`.
- **Lab settings** in `portal`: `push_hosts`, `push_ca`, `push_interval`, `push_contact`. Only
  `push_hosts` can add a destination, and only by name.

New vulnerable builds: `push_payload_details`, `push_to_revoked_device`, `push_any_endpoint`,
`push_follows_redirects`, `push_repeat`.

## Result

- **42 new tests.** 39 in `tests/test_push.py`, against a lab push service (`harness/push_service.py`)
  whose subscribers decrypt each message and check its VAPID signature with independently written
  code. 3 in `tests/process/test_push_service.py`, through a running service, end to end:
  1. a phone is enrolled and confirmed (step 48), signs in and subscribes;
  2. an account change the operator stages for Matt produces exactly one generic notice;
  3. revoking the phone on the Mac ends its notices and its subscription, read from the state
     database;
  4. another endpoint is refused, and accepted on `push_any_endpoint`.
- Full gateway suite: **1328 passed** in 698.09 s (1,286 before, plus 42).
- Process suite, **three consecutive times**: **340 passed** (449.35 s, 448.98 s, 449.42 s).
- **Planted bugs: 22 of 23 caught** after a clean baseline, each restored byte for byte. Five
  survived the first pass and now have tests:
  - notifying the same items again once the 2 minutes pass;
  - an extra VAPID claim (the claims must be exactly `aud`, `exp` and `sub`);
  - subscribing an inactive or another person's device, called on the broker directly;
  - switching off one device ending another's subscription;
  - the service passing push switches to the broker (a process test now runs one).

  One remains, and is **equivalent**: removing the explicit IP-address refusal, since no address
  can match a known push host.

## Limits

- **No real push service yet.** Apple's and Google's services, and a real iPhone with the portal
  on its Home Screen, are W10 hardware checks. The lab push service checks the encryption and
  signature with independently written code, not with a browser.
- **Polling.** A notice comes up to 5 seconds after something starts waiting, and none while the
  service is down. Rate-limit state is in memory, so a restart can bring one extra notice.
- **What push services learn:** that a push happened and when, and the portal origin in the
  VAPID claim (your tailnet host name). Never what waits.
- **The migration only adds a table,** so no older state fixture was saved for it. The existing
  migration tests run every saved fixture up to schema 13.
