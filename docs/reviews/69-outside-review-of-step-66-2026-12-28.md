# 69 Outside review of step 66, and what was done

**Received 2026-12-28 from Matt,** who had an agent from another model family review people and agents in the portal ([gateway step 66](../../gateway/reports/gateway-66-people-and-agents.md)), `4a9a1b2..50247d9`. It was given a prompt Claude wrote, naming the areas to attack. It read the code and reproduced both findings in its own harness; it couldn't run the project's tests.

**Triage and fixes by Claude (Opus 5.6), the same day.** Claude also wrote the step. The review covers this step only: it doesn't close W01, and a model's review can't be W09.

## Result

| # | Finding | Severity given | Here | Fix |
|---|---|---|---|---|
| 1 | A new agent under a used name can use a grant another person signed for the old one | High | **Reproduced** | When an invitation is redeemed, every live grant an earlier holder of the name had is revoked |
| 2 | With a reused session key, the earlier inviter controls an agent someone else admitted | Medium | **Reproduced** | An invitation stops counting once its session ends or the name is taken again |

**Finding 1** needs the old handle, which only the old agent had: another key can't fetch it (`requester_changed`). So it is chiefly the same agent, or whoever took its files, coming back under a new invitation with what Bob signed before Matt removed it. The hole is wider than removal: a session ended by the operator (`session.revoke`), then an invitation for that name, did the same, and had since invitations by portal in step 56. The fix is at redemption, so it covers both.

**It touches a decision.** [D36-C1](../decisions.md#d36-c1)(4) left other people's grants to them. They still are while the name is unused; when a new agent takes it, the grant to that name ends, and the other person's own root stays. The alternative is to end them at removal. Matt has yet to confirm it.

**Finding 2** had two more effects, fixed with it: the old invitation's code still answered a repeat, and the portal compared the new agent's first request with what the earlier person had picked.

**The design tradeoff** it names, that whoever uses the string first becomes the agent, is recorded in the step's limits. Nothing changes.

Tests: each finding, with the session ended by the person and by the operator, and finding 1 with a new key and the same one; each fix against its vulnerable build, `reused_name_keeps_grants` and `old_invite_owns_agent`.

## The review as received

> **Findings**
>
> 1. High — Reusing a peer name can reactivate another person’s old grant. The removal path revokes grants signed for the removing person but leaves another person’s grant live; a fresh invitation can then reuse the peer name. Grant checks bind the handle to that name, so the new session can use the old handle. Relevant code: broker.py:908, broker.py:1679, broker.py:1837, broker.py:3569.
>
>    Trigger: Matt connects `agent-1`. It asks Bob for a send grant, which Bob signs. Matt removes `agent-1`, then invites the same name again. The agent redeems the new invitation with a different key and presents its retained Bob-grant handle. The grant is still accepted for `agent-1`, despite the fresh session being created under Matt’s new invitation. I reproduced this against the commit’s in-process broker; the old handle passed the grant check after re-enrollment.
>
>    The tests miss this combination: test_people_and_agents.py:227 checks that Bob’s grant remains, while test_people_and_agents.py:276 tests name reuse only when the old grants were signed by Matt.
>
> 2. Medium — Reusing the old session key lets the previous inviter control someone else’s agent. Ownership is looked up from historical invitation rows using only peer name and key hash. The agent list also treats each matching historical row as redeemed. See broker.py:894 and broker.py:1122.
>
>    Trigger: Matt invites `agent-1` with key K, then removes it. Bob invites `agent-1`; the agent reuses K to redeem Bob’s invitation. Bob’s portal lists it as connected, and Matt’s old invitation also appears connected. Bob’s removal attempt is denied as `unknown_agent`; Matt can sign a removal that closes Bob’s session. I reproduced the full sequence, including the cross-person removal.
>
>    The existing owner-isolation test uses one invitation only; it doesn’t cover an old invitation and a later same-key enrollment.
>
> **Design tradeoff**
>
> D35-C2 explicitly accepts that whoever redeems the connection code first becomes the named agent. A stolen string can therefore let its thief claim that name. The thief gets no authority until a person signs the resulting root request, but signing it gives the thief the exact approved scope. That is an accepted risk under the recorded decision, not a defect against it.
>
> **Checks**
>
> The invitation is single-use for a different key, bounded by expiry, and same-key retries return the enrolled child while the invitation is live. The first-access pick is checked against the person’s limits; it grants nothing by itself, and MCP adopts it only after the person approves an active grant. Removal of the removing person’s own grants and session is persisted, and the service closes open connections.
>
> I reviewed commit `50247d9` directly; the attached checkout is still on `main` at `4a9a1b2`. `git diff --check` was clean. I couldn’t run the project tests: WSL returned `E_ACCESSDENIED`, and the available Windows Python has no pytest installed. The two findings above were reproduced with standalone in-process broker harnesses. No project files were changed.

(Line links are given as text.)
