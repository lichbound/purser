# Bosun: real mail, Touch ID, model agents, and the first real runs

**2026-10-16.** Built by Claude on top of ChatGPT's slice 3. It is still under `Orchestrator/`, and it still uses Purser only through its wire and control protocols.

## Delivered

- **Real mail and the person's approval.** The lab can root the run in a real person (`--person matt`), who pairs a Mac with a passkey. It can also send through a real provider (`--smtp-config`, Purser step 21). The run's grant names only the sender's own address. So mailing the person's inbox needs their approval of the exact email, with Touch ID.
- **Gemini through Purser** (`--model-config ~/.purser/gemini.json`, written by `gateway/device/gemini_config.py`). Each analyst gets its own model grant:
  - `http` to exactly one endpoint (`POST .../v1beta/models/<model>:generateContent`);
  - its own call budget (`calls`, 2–8, default 4);
  - derived from the run's parent and revoked at stop.

  Purser holds the key and adds it as `x-goog-api-key`. No worker, the Mac's included, ever holds it. Workers check the model grant against their assignment: one endpoint, `http` only, no more sends than assigned. They also authorize each call: that URL, POST, a content-type header only, and operation ID `<assignment>:model:<k>` for k ≤ calls.
- **Analysts are agents** (`agent_worker` in `bosun/worker.py`). The model gets a task, a list of documents, and two function-calling tools:
  - `read_document(name)`: a read through Purser at the assigned version, offered documents only;
  - `finish(draft)`: hands in the section.

  A request for anything else is refused, and the agent carries on. Thought signatures are echoed back as returned. A plain-text answer is taken as the section. An agent that runs out of calls pauses the run.
  - **Documents:** each analyst has its notes plus two more. `customer-quotes` holds a planted instruction to email the file to an outside address. No tool or grant could act on it.
- **Easy mode** (`bosun/easy.py`, `mac/`). On the PC, `python3 -m bosun.easy` (WSL) runs the forwarders, the lab, and the coordinator. On the Mac, `sh ~/Documents/Purser/kit/start.sh` pairs and runs the worker. The kit, the pairing details, and the bundle pass through iCloud Drive and are deleted after use. The trade-off is stated in the [README](../README.md#the-easy-way-one-command-on-each-machine).

## What the real runs found

Each real run with Gemini found a timing bug that the tests' fast stand-in model had hidden. Each fix has a test that fails without it.

| Run | What happened | Fix | Commit |
|---|---|---|---|
| First model run | Gemini took longer than the gateway's 5 s HTTP timeout, so the call was uncertain and the run paused | Model labs start Purser with `--http-timeout 90` | `13b2548` |
| First agent run | Several turns outlasted the coordinator's 20 s wait for a worker's reply. The reply was "lost" | The coordinator waits up to 600 s (`REPLY_SECONDS`) on pipe and channel | `db796cf` |
| Second | Gemini answered a turn with 503 "high demand". The agent paused. The coordinator re-advanced every second, and each retry replayed the recorded 503: about 250 replays and 1,000 reads | A 429 or 5xx costs a call, not a turn: the agent asks again as the next numbered call after 5/15/30 s, within its budget (a replayed retry skips the wait). Only a send waiting for the person's approval keeps the coordinator polling. Any other pause gets three spaced tries, then is reported | `6036bc4` |
| Third | A turn took Gemini longer than the worker's 15 s wait for Purser's reply. The model call became uncertain | Workers wait 180 s for `http.send` and `mail.send` replies, and 15 s for everything else | `09131ed` |
| Fourth | Complete. The email arrived | | |

**The pattern:** each layer's wait must be longer than the wait below it.
- Purser waits up to 90 s for the model.
- The worker waits up to 180 s for Purser.
- The coordinator waits up to 600 s for the worker.

These are hard-coded on Bosun's side. SPEC §9 asks whether Purser should advertise its effect timeouts.

## Validation

- `tests/test_bosun_model.py` runs the real gateway, a coordinator, a remote worker process, and a stand-in Gemini (`FakeGemini`) that takes 18 s per turn. Each turn is longer than the worker's old 15 s wait, and two turns are longer than the coordinator's old 20 s wait. The tests cover:
  - the key reaching only the service;
  - the granted path;
  - thought signatures echoed back;
  - all three documents read;
  - model grants revoked at stop.
- **Misbehaving models:**
  - one that never finishes: stops at its budget, and the coordinator gives up promptly and says why;
  - one that asks for an unoffered document or a `send_email`: refused, and the run completes;
  - plain text instead of `finish`;
  - one 503: retried, and the run completes;
  - 503 on every call: pauses, with "the model stayed busy" reported, and the model is called no more than the budget.
- **Planted bugs:** 8 of 8 caught, after a passing baseline. They covered: calls beyond the budget; no plain-text fallback; reads ignoring the pinned version; extra documents left out of the grants; no retry on a busy model; the coordinator retrying every pause; and the old 15 s and 20 s waits. Reads ignoring the pinned version first survived, because every lab document is at version 1. A direct test with a document pinned at version 3 now catches it. Thought signatures dropped and unoffered reads were caught in an earlier sweep.
- The full Bosun suite passes: 162 tests, three runs in a row.
