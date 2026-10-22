# Gateway step 14 report — status.get answered anyone

**2026-10-16.** Checking a claim in [note 64](../../archive/proposals/64-bosun-capabilities-and-purser-integration.md) turned up a real disclosure.

**The bug.** `status.get {"decision": id}` lets a caller reconcile after a lost acknowledgment. The server required some string as a handle but never checked it. It returned every journal entry with that ID. Decision IDs are sequential (`d-0001`, `d-0002`, …) and appear in error replies, so **any connected agent, local or remote, could read the whole journal**:

- mail recipients, Bcc included, and subjects;
- HTTP request URLs;
- invitation names and bounds;
- delegation chains and the people in them;
- approvals.

It broke the rule that denials don't reveal what exists.

## The fix

`status.get` now answers only when:

- **the handle is the caller's own;**
- **its grant is the one that acted, or one above it.** For an approved effect, the requester's grant or one above it also counts.

A revoked or expired handle still works, so a caller can reconcile after losing its authority. Everything else gets `denied`/`unknown_decision`, the same answer as for an ID that doesn't exist. The trusted, unfiltered lookup is still there for the harness and the tests, but the wire no longer reaches it.

## Result

- **449 tests pass**; 11 are new.
- **One unexplained failure.** Of the first three full runs, one had a single failure. My run printed only the totals, so I don't know which test it was. Three more full runs, and six runs of every timing-sensitive file, all passed. I couldn't reproduce it, so it's recorded here rather than explained. Suite runs now print the name of any failing test (`-rf`).
- **5 planted bugs, all caught:**
  - any caller seeing any real decision;
  - someone else's handle accepted;
  - the requester losing sight of its approved effect;
  - anyone sharing a root seeing a sibling's decisions;
  - the wire reverting to the unfiltered lookup.
- **New vulnerable build, `open_status`:** a confined intruder walking the IDs `d-0001` to `d-0039` reads the client's send, and in the model tests a sibling reads a Bcc recipient and the delegation chain. On the real build every one of those IDs is `unknown_decision`.

| Who asks | Sees the decision? |
|---|---|
| The agent that acted, and everyone above it | Yes |
| The requester of an approved effect, and everyone above it | Yes |
| A sibling under the same parent | No |
| An unrelated person or agent | No |
| A caller with someone else's handle | No (`wrong_peer`) |

## Limits

- **Decision IDs stay sequential.** They no longer reveal anything to an outsider, but random IDs would remove the guessing altogether. That would change every report and test that names IDs, so it's left for now.
- **Error replies carry decision IDs.** Those are the caller's own, which is fine.
