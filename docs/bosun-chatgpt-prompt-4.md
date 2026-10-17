# Prompt for ChatGPT: Bosun slice 4

Attach these files from the repository:

- `AGENTS.md`
- `gateway/protocol.md`
- `docs/reviews/65-purser-bosun-deep-review-2026-10-17.md`
- everything under `Orchestrator/` (slices 1–3 plus Claude's agent work since)

Then paste everything below the line.

---

This is Bosun slice 4. Since slice 3, Claude added:

- real mail;
- the Touch ID approval flow;
- analysts that are Gemini agents (function calling, model calls through Purser's HTTP tool, no key on any worker);
- a one-command demo (`bosun/easy.py`, `mac/`).

It all ran for real: two agents on two machines, Matt approved the email with Touch ID, and it arrived. Read `Orchestrator/reports/agents.md` first. It lists three timing bugs that real runs found. Then read review 65's sections on deadlines, bounded recovery, and the inspector. This slice is those three things.

Keep working only in `Orchestrator/`. Claude is changing `gateway/` at the same time (Purser step 22, the five findings of review 65). That work doesn't change the wire protocol except as noted at the end.

## Part A: work that fits its authority

**The problem.** Run grants last 600 s. Analysts run one after another. Each can take up to `calls` model turns (default 4), each up to 90 s at the gateway, plus busy-model retries of 5, 15, and 30 s. A slow night can outlive the grant mid-run. The run then pauses on an expired handle, which is confusing and wastes work.

1. **Estimate before starting.** Before assigning a step, compute a worst-case duration from the assignment: model calls × (the gateway's HTTP timeout + the largest retry pause), plus a fixed margin for reads and the write. Compare it with the remaining lifetime of every handle the step will use, from `handle.describe`. If it doesn't fit, don't start the step. Pause with a reason that names both numbers ("analyst_a may need 420 s; its grant has 180 s left").
2. **Size grants from the work.** The lab's run lifetime should come from the model configuration (calls per analyst, two analysts, assembler, sender, and the person's approval window), not a fixed 600 s. Keep a cap, and refuse a configuration whose worst case exceeds it, with a clear message.
3. **Keep the waits ordered.** Purser's HTTP timeout < the worker's wait for an effect reply (`EFFECT_REPLY_SECONDS`) < the coordinator's wait for a worker (`REPLY_SECONDS`). Put these in one place with a check that fails loudly if someone breaks the order.

## Part B: bounded recovery of a paused analyst

`Workflow.replace()` exists but is manual. Make analyst and assembler recovery automatic and bounded:

1. **When.** A step that paused for a cause a fresh attempt could fix gets one automatic replacement, up to `MAX_ATTEMPTS`. Examples: the model stayed busy; the agent used its turns without finishing; a worker reply was lost after its outcome was settled. A pause that needs a person (approval) or that leaves an effect uncertain is never auto-replaced. The coordinator prints what it replaced and why.
2. **No new allowance.** A replacement attempt must not get a fresh model budget. Today each generation derives its own model grant with `calls` sends, so replacing an analyst would double its model calls. Give each step one model allowance across all its generations, for example one pool per step derived once, with each generation's grant derived from it. Write the test as an attack: replace an analyst repeatedly; the total model calls across generations never exceed the step's allowance.
3. **No resend under a new ID.** Logical effect identity is separate from attempt identity. An uncertain effect from an earlier generation is never retried under the later generation's operation ID. The sender stays unreplaceable (it already is).
4. **Successors.** Keep the existing rule: no replacement once a successor consumed the result.

Each rule gets a named vulnerable control and a test that shows the attack succeeding on it.

## Part C: a read-only task inspector

`python3 -m bosun.inspect --ledger <run.sqlite> --config <coordinator.json> --run <id>` prints one run's state for a person. Keep it read-only: no derive, no revoke, no writes.

- the delegation chain, and each step's handles with their remaining sends and lifetime (`handle.describe`);
- the selected input versions and each verified artifact (object, version, digest, `written_by`);
- accepted effects and **unresolved reservations** (uncertain effects that still hold budget), from Purser's `status.get` over the coordinator's own connection;
- each step's state, generation, and last pause reason.

**Keep worker claims separate from gateway evidence.** Label each fact by its source: worker-reported, coordinator ledger, or Purser. `stop` should end by printing the same summary: what authority ended, and what was accepted or remains uncertain.

## What doesn't change

- Bosun stays an ordinary, untrusted client: no Purser imports and no Purser database reads.
- Workers keep their own keys. The coordinator never holds them.
- Tests use the real gateway through the lab, and `FakeGemini` for the model (see `tests/test_bosun_model.py`). Never read `~/.purser/icloud.json` or `~/.purser/gemini.json`, and never send real mail.
- The existing 162 tests keep passing.
- Run the mutation check (baseline first) and three full runs in a row before handing back.
- Write `reports/slice-4.md`, with the same sections as slice 3, plus any requests to Purser.

## From Purser step 22 (in progress)

- An uncertain HTTP effect whose grant was revoked or expired is no longer resent by reconciliation (D24). It stays uncertain until a status lookup or the operator settles it. Bosun's inspector should show it as an unresolved reservation.
- A new pause point, `send.connected`, may appear in `pause.arm`. Bosun needn't use it.
- No other wire changes are planned. If you need one, put it under "Requests to Purser" rather than working around it.
