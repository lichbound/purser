# Bosun slice 11: typed Gemini

**2026-11-26.** The second slice of the golden path, [D34](../../docs/decisions.md#d34). Under a
person-signed root, Bosun's analysts now call Gemini through Purser's typed `gemini.generate`
([D32-C2](../../docs/decisions.md#d32-c2), gateway step 44) rather than raw `http.send`. That
route is closed under signed roots, which may not grant raw access to an endpoint a typed
operation covers. All Bosun code is under `Orchestrator/`, and Bosun still imports no Purser
code. The gateway gains only a test-only launcher in `gateway/testsupport/`; nothing under
`gateway/purser/` changed. No live service, identity, credential or system setting was touched.

## Delivered

- **A typed model in the report's configuration.** `Report.model_operation` is
  `{"op": "gemini.generate", "origin", "model", "max_output_tokens"}`, the alternative to
  `model_endpoint`. A report may have one or the other, never both. Only `gemini.generate`
  is accepted, with one model and a ceiling of 1 to 65,536 tokens. Old runs and interim
  coordinators are unchanged: the field defaults to none, so their stored configurations
  and schedule fingerprints compare as before (D34(7)).
- **Signed setup asks for the typed operation.** `bosun.signed --model NAME` (with
  `--max-output-tokens`, default **8192**; `--model-origin`, default Gemini's; and
  `--model-calls`, default **2**) asks for `operations: [{gemini.generate, origin,
  {models: [NAME], max_output_tokens}}]` and no endpoints. The person's device shows it in
  plain words. The budget is unchanged: 2 calls per analyst plus the one send, per report.
  The 8192 default is there because Gemini 2.5 counts thinking toward the cap, so a small
  cap returns empty answers.
- **Grants narrow to the operation.** The step's model allowance and each analyst's model
  grant carry exactly that one operation entry and the call budget. They have no endpoints,
  objects, recipients or spend. The allowance stays apart from the report's one send, as before.
- **The worker refuses anything wider.** On assignment, a typed model grant must hold exactly
  the assigned entry: no other model, no higher ceiling, no second operation, no raw
  endpoint, no spend, and no more calls than assigned. A raw assignment now also refuses a grant
  that carries an operation. Under a typed assignment the worker sends only `op.call`, never
  `http.send`, with arguments exactly `{op, fields, idem}`. The fields are only `model` (the
  assigned one), `contents`, `systemInstruction` and `tools`. The token cap and temperature
  are the gateway's, so an agent can't raise them. Operation IDs are the numbered model
  calls, as before.
- **The agent loop is unchanged.** It still reads documents through Purser, echoes thought
  signatures, and retries a busy model as the next numbered call. Only the call it sends
  is different.
- **The test-only launcher.** `gateway/testsupport/lab_origins.py OPERATION=http://127.0.0.1:PORT
  purser.service ...` adds a loopback origin to a typed definition, then runs the real
  service. The service still refuses `operation.origin`. The launcher is not `purser/`
  code, takes no configuration or environment variable, and accepts only loopback `http`
  origins. Bosun's service fixture uses it when a test sets `lab_origins`.

## Tests

`tests/test_bosun_typed_model.py` has **24 tests**. The end-to-end ones run a **real signed-mode
Purser service** that reaches the stand-in Gemini (`FakeGemini`, from `test_bosun_model.py`)
through the launcher. The person is the software passkey of `person_device.py`. The key is
stored with `purser-admin credential set`, as an operator would type it.

- **Signed setup with a typed model runs a whole report.** The approved scope has the
  operation and no endpoints, and the adopted root describes the same. One mail reaches the
  SMTP provider. The stand-in's own log shows four calls (two turns per analyst), each with
  the key Purser added, on the model's path, with `generationConfig` exactly
  `{"maxOutputTokens": 2048}` as the gateway set it, and thought signatures echoed. The
  journal shows two model grants holding only the operation. Each call's decision records
  the gateway's summary (model, cap, size, turns), never the prompt. The key is in no file
  under Bosun's directories.
- **A raw Gemini endpoint under a signed root** is refused with `typed_operation_required`,
  and nothing reaches the person.
- **Configuration bounds:** other operations, a zero or too-large ceiling, a bad model name or
  origin, an extra key, and both raw and typed at once are all refused.
- **The worker's checks**, each run on the real build and on its switch: a wider model grant
  (an extra model, a higher ceiling, an extra operation, a raw endpoint, spend, a bigger budget)
  is refused, and accepted on `grant_width`. A call outside the assignment (another
  operation, a call beyond the budget, an origin or account, another model, a token cap,
  a temperature, no contents) is refused, and accepted on `operation_bounds`. The wrong
  handle is refused. So is raw `http.send` under a typed assignment, a malformed typed
  assignment, and a raw assignment whose grant also holds an operation.
- **The agent sends only `op.call`**, with the assigned model and the four allowed fields,
  under the numbered operation IDs.

Results:

- Neighbouring files (`test_bosun_model.py`, `test_bosun_signed.py`, `test_bosun_assignments.py`,
  `test_bosun_workflow.py`): **87 passed**.
- **17 of 17 planted bugs caught** after a clean baseline, each restored byte for byte. Two
  survived the first pass and now have tests: skipping the check of a typed assignment's
  shape, and letting a raw assignment accept a grant that also holds an operation.
- **Full Bosun suite** at the checkpoint (`tools/checkpoint.sh bosun`, a copy on WSL's disk, against
  the current gateway, disposable file profile): **381 passed** in 118.03 s (357 before, plus 24).
  The gateway suite wasn't rerun: no file under `gateway/purser/` changed, and the launcher is
  used only by Bosun's tests.

## Limits

- **Not run against Gemini.** The stand-in takes Gemini's place, as in step 44. The `--real`
  run is part of slice 12.
- **Interim coordinators still use raw `http.send`.** That is deliberate (D34(7)). They move to
  the typed operation only by being set up again with `bosun.signed`.
- **Token use beyond the cap isn't budgeted.** The call budget and the per-call ceiling
  together bound it, as step 44 records.
- **The launcher is test support.** A real install reaches only the origins in the reviewed
  definitions.
