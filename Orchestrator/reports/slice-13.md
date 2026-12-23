# Bosun slice 13: changing the model after setup

**2026-12-12.** W12(a), under [D35-C7](../../docs/decisions.md#d35-c7): the Bosun half of the model
change; the gateway half is [step 61](../../gateway/reports/gateway-61-envelope-change.md). Bosun
still imports no Purser code. No live service, identity, credential or system setting was touched.

**Status:** built and tested here against a real signed-mode service and a stand-in Gemini. Not yet
run on the VM (see "On the VM" below).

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

## Limits

- Two commands, one per program, since Bosun imports no Purser code; Bosun prints the gateway's.
- Typed Gemini only; a raw-endpoint coordinator has no `model_operation` to change.
