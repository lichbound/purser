# Gateway step 66: people and agents in the portal

2026-12-23. The second slice of [D36](../../docs/decisions.md#d36), simple setup and access for end users: (4) one command
gives another person access, (5) one page connects an agent, and (7) a person can remove their own agent. The choices made
in building it are [D36-C1](../../docs/decisions.md#d36-c1). No schema change; wire protocol 1. The live service, its state
and Matt's private files were not touched.

## What it does

**Another person** (D36(4)). `purser-admin person add sam` asks one question, whom Sam's agents may email, unless Sam
already has limits. It saves them, then opens the 15-minute link, and prints the message to send: join the network (for a
Tailscale portal, with a place for the share link), open the link and make a passkey, and read the fingerprint out in a
call. It waits, then asks for the fingerprint as before, and offers a new link if the first ran out. A mistyped address
makes no link. It never changes the limits of someone who has them.

**Connecting an agent** (D36(5)). Agents, then Connect an agent, is one page:

1. Name the agent and pick its first access: documents to read or change, how many emails and to whom, and for how long.
   Only what the person could sign for is offered.
2. Sign. The text says the agent gets no authority yet, and what it will ask for.
3. On the agent's computer, run `purser_agent.py connect` and paste the string the page shows. It makes the key, enrolls,
   asks for the picked access, and prints the line that adds Purser to Claude Code or another MCP client.
4. The page is waiting, says whether the request is what was picked, and opens it to be signed. The agent's tools then work.

The two signatures stay separate: a stolen string is worth nothing until the person signs what it asks for.

**A lost reply** (X02). The agent saves its key before sending the code. The same key gets the same answer again while the
invitation lasts, so the same command finishes the job.

**Removing an agent** (D36(7)). A signed action ends the agent's session, everything this person signed for it and its
waiting requests, and closes its connection. Its name can be used again. What someone else signed for it stops working, and
ends if a new agent takes the name.

**Snapshots.** `purser-admin snapshot ~/.purser/snapshots/X` failed with `no_parent` on a new install. It now makes that one
folder.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `enroll_retry_any_key` | only the enrolled key gets the answer again | another key gets the agent's handle |
| `remove_any_agent` | only the person who admitted an agent removes it | Bob removes Matt's |
| `remove_keeps_session` | removing ends the session | the agent still has one |
| `remove_keeps_grants` | removing ends what was signed | the agent still reads |
| `reused_name_keeps_grants` | a new agent gets nothing an earlier one of its name held | it uses what Bob signed for the old one |
| `old_invite_owns_agent` | only the invitation that made the session says who admitted it | Matt's old one makes Bob's agent his |
| `first_access_unmarked` | a different first request is pointed out | it is shown as what was picked |
| `connect_key_unsaved` (SDK) | the key is saved first | a lost reply strands the agent |

## Result

In a cloud container (Python 3.12, Bubblewrap 0.9), 2026-12-23, one full run of each suite:

- **Gateway: 1,920 passed** (1,848 before). The four flake-prone files passed three times in a row, 28 each. The TPM
  round trip was skipped, as the container has none.
- **Bosun: 420 of 422 passed.** The two that failed, on the cap on forks, always fail in that container.
- **WSL checkpoint** on `50247d9`, 2026-12-24: **1,920 gateway** and **422 Bosun tests** passed, and the TPM round trip. The
  flake-prone files passed twice, and the third time one test failed:
  `test_revocation_under_load_leaves_an_exact_record[acks-late]`, for a sender that was never refused. **The test was wrong,
  not the gateway.** It stopped its senders 0.2 s after the revocations, which can catch one whose last send was admitted
  just before its own. Without that wait it failed in three runs of three, and the journal showed that sender's last send
  before its revocation and none after. Each sender now runs until it is refused, and the test also checks that the journal
  has no send after its grant's revocation.
- **29 of 29 planted bugs caught.** Three survived at first (a root left live after a removal, another
  person's root ended by one, and a question asked before refusing someone enrolled). Each got a stricter test, and was then
  caught.
- **The page in a real browser:** Chromium at a phone's size, with a virtual authenticator, against a real service: a first
  passkey, a picked access, the string pasted into the real command, the request signed when the page opened it, the agent
  ready, then removed. No script errors. This was a one-off; no test in the repository drives the page's script.

## On a VM

On `pursertrial`, at `50247d9`. **Without a phone, 2026-12-24:** the service moved from step 65 and checked clean, `snapshot`
made its folder, someone enrolled was refused before any question, mistyped addresses and no answer made no link and saved
nothing, an unused link was offered again, and `connect` refused a bad string.

**With Matt's phone, by 2026-12-28, every step worked:** a passkey for someone new, confirmed by its fingerprint; an agent
connected with a picked document; its running MCP server refused before the signature and working about a second after it,
with nobody asked again; documents and email outside the pick refused; the same string twice; removal, which stopped a running
agent; and the name used again by a new agent, with the old key refused. `claude mcp add` took the printed line and Claude Code
2.1.358 connected.

What it found, all fixed since and [run again](#re-check-2026-12-28):

| Found | Now |
|---|---|
| A second Claude Code window with the same agent only said `CONNECTION_CLOSED` | It connects, each answer says another program is using the agent, and it takes over when that one closes |
| A removed agent's name couldn't be connected again on the same computer | `connect` asks the gateway; if the old agent is gone, its files are renamed `NAME.json.removed-…` and kept. A live agent's, or one a program still uses, are never moved |
| After a removal, answers alternated between `unknown_session` and "the answer was lost" | The first call can still be lost if the removal lands while it is on its way. Otherwise it says each time that the agent was removed, and not to retry |
| `connect` with a removed agent's string said it could still ask for access | It says the agent was removed, and to make a new string |
| A refused `connect` left an unused key behind | It is deleted when the refusal is final |
| On the phone, switching apps to paste the string paused the page, so the request was opened from the notice (the cause is likely, not checked) | Coming back to the page looks at once, and the page mentions the notice. Checked in Chromium with the page's timers stopped |
| A mistyped address showed an internal error; a bad string's message ended in two full stops | Both are in plain words, and the address is asked for again |

The agent's library now also checks, before it sends, whether the gateway closed its idle connection, and opens a new one. A
request that was sent is still never sent again. Of the 1,938 gateway tests run once in the cloud after these fixes, one failed:
it expected the first call after a listener's restart to fail, and now that call works. It was changed to say so. Three bugs
planted in the new code were each caught. The page's change was checked only in Chromium, by hand. Rerunning the changed files
also showed a race in step 65's listener tests, where a sandbox is stopped before it can say its channel ended; the tests
now accept both.

Not covered: a signed-in Claude Code using the tools, a really lost enrollment reply, email in a first access, an agent on
another computer, the new person connecting an agent, and Ubuntu 24.04.

### Re-check, 2026-12-28

At `f9f0477`, with every fix above and those from the review. **It passed.**

- **WSL checkpoint:** **1,940 gateway** and **422 Bosun tests**, the TPM round trip, and the flake-prone files three times.
- **On the VM:** a second program answered `in_use` and worked once the first ended; an agent removed from the phone while it
  read once a second went straight to `unknown_session` with the plain meaning; its string said it was removed; a new agent of
  that name connected on the same computer once the old program was closed, with the old files kept; a refused `connect` left
  no key; a mistyped address was asked again.
- **On the phone,** a screenshot shows the request open over the Agents page, saying it is what was picked, with the notice not
  yet opened. The page seems to have opened it by itself.
- The review's two findings were covered by their tests, not tried by hand on the VM.

## Outside review, 2026-12-28

A reviewer from another model family read `4a9a1b2..50247d9` and found two defects. Both were reproduced here and fixed
([review 69](../../docs/reviews/69-outside-review-of-step-66-2026-12-28.md)):

1. **A new agent could use what another person had signed for an earlier agent of the same name,** if it had the old handle.
   Those grants now end when the name is taken.
2. **With the old session key, an agent Bob admitted counted as Matt's,** if Matt had once admitted it. Matt could remove it
   and Bob couldn't. An invitation now stops counting when its session ends.

One full gateway run in the cloud after the fixes: 1,933 passed and one failed, a vulnerable control that the new rule had
closed (`invite_claims_names`). The rule now steps aside in that build. The WSL checkpoint has [passed since](#re-check-2026-12-28).

## Limits

- **One program at a time uses an agent on a computer,** because its saved operations are what keep a repeated call from
  acting twice. Two Claude Code windows need two agents. The connector (slice 3) could share one between them.
- **`claude mcp list` shows a removed agent as connected:** it only checks that the program starts.
- **The page's download is this repository,** and needs git and Python's `cryptography`, on Linux or WSL. The connector
  (slice 3) replaces it.
- **The string has to reach the agent's computer.** Someone who opens the page on a phone must send it there themselves; the
  page suggests using a browser on that computer.
- **Whoever uses the string first becomes the agent.** They get nothing without a signature, and the real agent is then
  refused, which is the sign of it.
- **Web endpoints and typed operations aren't on the page.** An agent asks for those itself, as before.
