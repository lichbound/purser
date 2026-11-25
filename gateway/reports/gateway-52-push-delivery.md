# Gateway step 52: a failed notice stays due

2026-11-24. Fixes I1 of the [independent review of steps 40–51](review-40-51-2026-11-24.md).
No schema, wire or page change. The live service, Tailscale, and Matt's private files and system
settings were not touched.

## The bug

Step 49's sender decided what was due and recorded it as told *before* sending. That meant marking
the waiting items as seen, starting the 2-minute window, or setting the recovery's 6-hour clock.
When all three attempts failed (5xx, 429 or no answer), nothing was undone:
- a waiting item was never notified, because it already counted as seen;
- a recovery notice waited six hours for its next repeat.

Authority was never affected, and the portal stayed the source of truth, but an outage at the push
service silently lost notices. Step 49's failing-service test checked the three attempts, but
never a later pass after the service recovered.

## What changed

- `Notifier._due()` now works out what's due and returns it with what to record, without changing
  anything about what the device has been told.
- `tick()` records it **only after the push service accepts the notice**.
- A failed notice stays due and is tried again after 60 seconds
  (`RETRY_AFTER_FAILURE_SECONDS`), not at every 5-second pass, then at each pass until delivered or
  no longer due.
- The 2-minute coalescing, the 6-hour recovery repeat, the three attempts per send, the generic
  texts and the 404/410 handling are unchanged.
- A new broken build, `push_marks_before_delivery`, records before delivering, as step 49 did.

## Result

- **Two new tests in `tests/test_push.py`,** each run on the real build and on
  `push_marks_before_delivery`:
  - a waiting item: the push service fails three times, then recovers. On the real build
    there's no retry at the very next pass, exactly one notice after a minute, and none again
    for the same item. On the broken build nothing arrives. Authority is untouched either way.
  - a recovery: the same outage, then a high-urgency recovery notice a minute later. On the
    broken build nothing arrives until the 6-hour repeat.
- `harness/push_service.py` gains a `/flaky/` path that fails while `down` is set.
- Full gateway suite: **1370 passed** in 662.17 s. That is 1,368 at step 51, plus these 2; the
  8 QR decode tests, which skipped in step 48's first run, now run.
- Process suite, **three consecutive times**: **350 passed** (401.69 s, 405.15 s, 399.49 s).
- **6 of 6 planted bugs caught** after a clean baseline, each restored byte for byte:
  - never recording a delivered notice;
  - no pause after a failure;
  - ignoring the pause;
  - forgetting which recoveries were told;
  - not starting the 2-minute window after delivery;
  - recording before delivery.

## Not changed

The review's I2–I4 are design risks, not bugs:
- **I2 needs Matt's disposition:** the notifier's memory resets at a restart, which can repeat one
  generic notice. The recommendation is to accept and record it rather than add a migration.
- **I3 and I4 are covered** by protecting the database and its backups, and by the portal's
  browser protections. Nothing changes for them.
