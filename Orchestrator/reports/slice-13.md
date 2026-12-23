# Bosun slice 13: changing the model after setup

**2026-12-12.** W12(a), under [D35-C7](../../docs/decisions.md#d35-c7): the Bosun half of the model
change; the gateway half is [step 61](../../gateway/reports/gateway-61-envelope-change.md). Bosun
still imports no Purser code. No live service, identity, credential or system setting was touched.

**Status:** built and tested here against a real signed-mode service and a stand-in Gemini. Run on
the VM on 2026-12-23: the change worked both ways ([VM results](#vm-results-2026-12-23)).

## Why

On the golden-path VM (2026-12-05) Google retired the model mid-run. Moving the analysts took a hand
edit of the envelope in `service.json` and of `authority.json`'s saved scope, so the renewal asked
for the new model ([slice 12](slice-12.md#vm-results-2026-12-05), W12(a)).

## Delivered

- **`python3 -m bosun.signed model NEW_MODEL [--config PATH]`** (`signed.change_model`) saves a scope
  naming the new model in `authority.json` and makes a renewal due. It prints the next step,
  including the exact `purser-admin envelope change PERSON --add-endpoint … --remove-endpoint …`
  line for the operator.
- **The configuration keeps the old model until the person approves.** The scheduler's next tick
  asks for the renewal (`waiting_for_authority`) and starts no report. Only once the renewal is
  approved does `ensure_authority` move `coordinator.json`'s `model_operation` to the model in the
  approved scope (`take_model`). So no report runs under a root that doesn't name the model it
  calls, and the person's approval is still the only way the new model is used.
- **Refused:** an interim coordinator (its model is the operator's), no typed model, the same model,
  a malformed model name, a renewal already asked for, or a saved scope that no longer names the
  configured model (a change already waiting).

Vulnerable build: `model_change_early` writes the new model to the configuration at once.

## Tests

`tests/test_bosun_model_change.py`, 5 tests, through the real scheduler and gateway:

- **The whole change, with no hand edits:** a report on model A (4 calls on A in the stand-in's own
  log); `purser-admin envelope change` with the service running; `bosun.signed model B`, after which
  the configuration still says A, the tick waits for authority and starts nothing, and the pending
  request names B; the person approves; the next report makes 4 calls on B, and the configuration
  says B. `service.json` holds what the command wrote, `.prev` holds A, and `check` warns that the
  first root still names A.
- `model_change_early` against the real build; each refusal; an interim coordinator.

Planted bugs, each caught: the configuration never takes the approved model, and a change accepted
while a renewal is asked for.

Full Bosun suite, run beside a clean copy of `main` on a cloud Linux machine: 413 passed here and
408 on `main`, with the same 3 failures on both (`test_bosun_confine.py`'s fork-cap and restart
tests, which depend on that machine's limits). The WSL checkpoint passed on
2026-12-22, together with [gateway step 62](../../gateway/reports/gateway-62-review-findings.md#result): 416 Bosun tests.

## On the VM (Matt's hands)

The test for W12(a) on the golden-path VM, after the change is released:

1. `purser-admin envelope change PERSON --add-endpoint 'POST https://generativelanguage.googleapis.com/v1beta/models/NEW:generateContent' --remove-endpoint '…/OLD:generateContent'`, then `purser-admin check`.
2. `python3 -m bosun.signed model NEW`.
3. Run the next report; approve the renewal on the phone; the report's calls go to NEW.

No restart and no edit to `service.json` or `~/.bosun`.

## VM results (2026-12-23)

Written up from the report of the session that ran it on Matt's PC; the evidence is kept there. The golden-path VM
(Ubuntu 26.04.1) was first upgraded from `v0.60.1` to `v0.62.0` with `purser-admin upgrade` (schema 13 before and after).

| Change | Next report | Result |
| --- | --- | --- |
| `gemini-3.5-flash-lite` to `gemini-3.5-flash` | `golden-real-000004` | Call 1: HTTP 200 in 11 s. Call 2: **uncertain** 30.7 s after its intent, matching the default `http_timeout` of 30 s. The report can't finish |
| back to `gemini-3.5-flash-lite` | `golden-real-000005` | Completed: 4 calls, all HTTP 200, and one email accepted (SMTP 250) after approval |

- **W12(a) is met.** Each change took the two commands and Matt's approval on the phone; the configuration kept the old
  model until then. Neither needed a restart, or a hand edit of `service.json` or Bosun's model settings.
- **The uncertain call was handled as designed:** Bosun didn't retry it, and its reservation is still held.
- **Two hand edits had other causes:** confirming the clock after the VM restarted ([since fixed](../../gateway/reports/followup-2026-12-23-clock.md)),
  and setting the stuck run aside, as on 2026-12-05.
- Afterwards `check` warns, correctly, that the superseded root names an endpoint the envelope no longer holds. A root
  request expired after about 5 minutes, and Bosun asked again by itself.

**Open, not decided or built:** a longer or per-operation HTTP limit for model calls, and a Bosun command to abandon a
stuck run.

## Limits

- Two commands, one per program, since Bosun imports no Purser code; Bosun prints the gateway's.
- Typed Gemini only; a raw-endpoint coordinator has no `model_operation` to change.
