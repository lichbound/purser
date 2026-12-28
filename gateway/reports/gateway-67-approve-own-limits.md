# Gateway step 67: approvals within the person's own limits

2026-12-28. [D19-C1](../../docs/decisions.md#d19-c1), which amends D19. No schema change; wire protocol 1. The live service,
its state and Matt's private files were not touched.

## Why

An agent connected the ordinary way could never get a one-time approval for anything outside its grant. Signing its access
makes a root of the person's and a grant of the agent's **with the same scope**, and D19 let a person approve only what their
own grant could do. So the request reached the phone, was signed, and was then refused as `out_of_scope`. The MCP server's
instructions told agents to ask for exactly this. Earlier tests missed it because their person holds a wider root than the
agent, which is how the operator issued them before signed roots.

## What changed

- **The ceiling is the person's own limits.** Under a root they signed, a person can approve one exact effect if they could
  sign for it now: recipients and endpoints within their envelope, and a change to a document they own or hold a live write
  share of. It's checked at the request, the decision and commit, and for sends again before handoff.
- **What stays.** The operation, account and attachments must already be the agent's. The effect is paid from the same budget
  and counts once. Both grants must stay live. The approval is for one effect, once, for 5 minutes, and no grant gets wider.
- **Who.** Only the person who signed the root. Someone holding part of another person's root stays inside what they were
  given, and an interim operator root keeps the earlier rule.
- **Documents.** One the root names keeps the exact share it was signed on, so a new share doesn't revive it (D31(3)). A root
  that names none has no recorded basis, which the earlier check reads as "no limits"; here it's held to ownership.
- **Typed operations.** Raw HTTP to what one covers is `typed_operation_required` (D32-C2(2)).
- **The signed text** adds: "This is outside what you gave this agent. Approving allows it once and changes nothing else."
- **Hopeless requests stop early.** Under a signed root, one that nobody could approve is refused when it's made. Someone
  else's document gets the same answer as one that doesn't exist; before, it was accepted and waited.
- **The MCP instructions** say when to use `request_approval`, when `request_access`, and to stop and say what was needed when
  either is out of scope.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `approval_beyond_delegate` | only the root's own signer | Bob approves past what Matt gave him |
| `approval_typed_raw` | typed endpoints stay typed | raw HTTP reaches a Stripe operation's endpoint |
| `approval_beyond_unsaid` | the added line | the text doesn't say it |
| `approval_late_refusal` | the early refusal | a hopeless request waits; someone else's document looks different |

`envelope_approval_unchecked`, `envelope_skip_recheck` and `object_skip_commit` are run against the new path too.

## Result

In a cloud container (Python 3.12, Bubblewrap), 2026-12-28:

- **Gateway: 1,945 passed, 1 failed, 9 skipped** in one full run. The failure,
  `test_a_killed_listener_comes_back_and_nothing_is_lost`, was a TLS connection reset under load, in code this step doesn't
  touch; it then passed three times alone. The cause wasn't looked into.
- **Bosun: 420 of 422 passed.** The two that failed, on the cap on forks, always fail in that container.

- **The four flake-prone files** passed three times in a row, 28 each.
- **32 of 37 planted bugs caught.** 20 were caught at first. The other 17 led to more tests (Cc and Bcc, an operator's
  interim root, a web request outside the person's own limits, an attachment whose share ended, a person with nobody above
  them), which caught 12 of them. The gateway's code didn't change. The last 5 change nothing visible: three remove a check
  that narrowing already guarantees (the operation, an attachment's scope and its pin), one counts an agent's own delegator,
  whose grant is never wider than the person's, and one uses the approval's document check for an ordinary write, where the
  two agree.

**Not yet done:** the WSL checkpoint. The tests added after the full run were run by file, not in another full run.

## Limits

- **Not on a real phone.** The portal's path was run over HTTPS with a software passkey.
- **Typed operations** still can't be approved one at a time.
- **An attachment or account outside the grant** still needs a new access request.
- **An agent can learn whether an address is within its person's envelope,** by asking. `root.request` already told it that.
- **The person isn't told** when a request is refused early.
