# Gateway step 62: five review findings

2026-12-21. Matt asked for a review of the project, then for all five of its findings to be fixed
and its broader concerns improved, before the WSL test that was next. Claude (Opus 5.6) wrote the
review and this step, so neither is independent. No schema or wire version change. The live
service, its state and Matt's private files were not touched, and real Gemini was not called.

Written as step 61 and renumbered on 2026-12-22, when it was rebased onto
[step 61, changing an envelope](gateway-61-envelope-change.md). The checkpoint was run
again after that rebase; both results are below.

## The findings

| | What was wrong | What an agent or stranger could do | Now |
|---|---|---|---|
| 1 | `gemini.generate` passed `tools` and `contents` through as given | Reach the open web through Google's servers, with document text in the address, on a grant that says "call this model" | Only function declarations, and only parts that carry their own content |
| 2 | A mail's `DATA` and message were sent under the broker's lock | A slow mail server held up everything else, revocations included: 3.31 s measured with a 3 MB attachment | The upload runs without the lock, and authority is checked again before the message is ended |
| 3 | A remote connection could stay open without signing in | 256 idle connections from strangers kept every agent out | 10 seconds to sign in, and strangers make room when the gateway is full |
| 4 | Every reply on a connection was kept until it closed | One agent reading a large document repeatedly grew the gateway's memory without limit | The last 64 replies, up to 512 KiB, and always the newest |
| 5 | The MCP tools couldn't ask for typed operations, spend or read budgets, or show them | Nothing unsafe: a model just couldn't use GitHub, Stripe or Gemini operations it needed a person to sign for | The scope takes all three, and the tools describe every operation |

## What changed

**Gemini (`operations.py`).** The check is a list of what's allowed, so a tool or part Google adds
later is refused until someone adds it here. The list was made from Google's published v1beta
schema, whose `Tool` also has `googleSearch`, `googleMaps`, `fileSearch`, `urlContext`,
`mcpServers`, `codeExecution` and `computerUse`, and whose parts may name a file by public URL,
also inside a function's response. The text a person signs now ends "no web search, links or other
tools run by Google".

**Mail (`smtp.py`, `broker.py`).** Moving `DATA` alone wasn't enough: a server that reads slowly
holds the connection just as well. A mail now has three parts: connect, upload everything but the
closing `.`, and send the `.`. Only the last happens under the lock, straight after a second final
check. A message without its `.` isn't submitted (RFC 5321 §4.1.1.10). If authority ends during the
upload, the gateway hangs up, the agent gets the denial, and the send is `uncertain`, keeping its
budget: only the server could say it dropped the part it had (invariant 4). `send.uploaded` is a
new pause point there.

**Connections (`broker_server.py`).** A deadline alone wasn't enough either, because strangers can
reconnect. At the total, the connection open longest without signing in is closed to make room. A
signed-in agent is never dropped. `status` counts both kinds of closing in `dropped_unsigned`, and
`limits.sign_in_seconds` changes the deadline. The per-agent count and the sign-in are now one
step, so parallel sign-ins can't pass the limit together.

**MCP (`sdk/purser_mcp`).** One table holds each operation's origin, example limits and example
fields; the tool descriptions are made from it. The SDK can't import the gateway, so a test builds
every example with the gateway's own definitions.

## The broader concerns

- **Test switches in the installed code.** `purser.service`, `purser-admin` and the device helper
  no longer have an option that turns a protection off. Tests use
  `testsupport/lab_switches.py`, and a test holds that each command refuses `--vulns`. The switches
  themselves are still in the package, reachable only by code already running in the process.
- **No outside check of what's pushed.** `.github/workflows/tests.yml` runs both suites on GitHub's
  Ubuntu 24.04, with read-only permissions and a pinned action. **It has not run:** that needs a push.
- **Dense records.** SPEC §7's one table of 65 rows is now seven by topic, every row kept word for
  word. The README opens with what Purser is and where to go, and its handoff is shorter.
- **`checkpoint.sh`** deleted earlier runs' logs on each run. It keeps them now.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `typed_open_tools` | the Gemini lists | each web tool and file link reaches the service |
| `upload_under_lock` | the unlocked upload | a revocation waits for a slow mail server |
| `no_upload_recheck` | the check after the upload | a mail is delivered after its grant is revoked |
| `unsigned_forever` | the sign-in deadline | a stranger's connection outlasts it |
| `unsigned_keep_slots` | making room | strangers filling the gateway keep an agent out |
| `keep_all_replies` | the bounds on kept replies | old replies are still answered |

## Result

Checkpoint in WSL (Ubuntu 24.04), 2026-12-22, after the rebase onto step 61 and Bosun slice 13:

- **Gateway: 1,664 tests pass** (1,663 from the disk copy, and the Windows TPM round trip from the
  checkout).
- **The four flake-prone process files:** 28 of 28, three times in a row.
- **Bosun: 416 tests pass.**
- The planted bugs weren't run again.

Checkpoint in WSL (Ubuntu 24.04), 2026-12-21, before the rebase:

- **Gateway: 1,652 tests pass** (1,651 from the disk copy, and the Windows TPM round trip from the
  checkout). Before the step, 1,610 passed and the TPM test wasn't run.
- **The four flake-prone process files:** 28 of 28, three times in a row.
- **Bosun: 411 tests pass** against the changed gateway. Bosun's own code didn't change.
- **Planted bugs:** 34 bugs on the risky lines; 32 caught at first. The two survivors were a stopped
  mail that wasn't hung up until its deadline, and dropped replies that still counted against the
  bound. A tighter test and a new one catch both.
- **Two existing tests changed.** One in `test_admission_limits.py` held that strangers filling the
  gateway turn newcomers away; it now holds that they make room. The test of the default limits
  gained the new one.

## Limits

- An HTTP request, at most 1 MB, is still written under the lock, bounded by the HTTP timeout.
- A mail stopped mid-upload holds its budget for good unless its outcome is settled.
- A flood fast enough to displace an agent in the moments before it signs in would still delay it.
  The portal has its own connection cap and per-operation timeouts, not this rule.
- If Google adds a new part to its replies, Bosun echoing that reply back is refused until
  `operations.py` names it.
- An older release refuses a `service.json` that sets `sign_in_seconds`. Take it out before going back.

## For Matt

1. **Two behaviours to confirm.** D32-C1 set the totals but not who yields. This step chose to drop the
   oldest connection that hasn't signed in, and a 10-second default.
2. **Splitting the trusted core.** `broker.py` is large, and the portal runs in the same process as
   the broker, so a flaw in its web code is a flaw beside every key. *Recommendation:* move the
   portal to its own process first, since it faces the network and already has a narrow job; split
   `broker.py` later, by moving code only, with no change of behaviour in the same step.
3. **An independent review of steps 52–62** (W01), before the live upgrade (W06).
