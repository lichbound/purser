# Gateway step 56: connect an agent from the portal

2026-11-26. The third deployment step of [D35](../../docs/decisions.md#d35): a person admits an agent
from the portal, with a phone and no helper. Matt accepted the six recommendations of the proposal
as [D35-C2](../../docs/decisions.md#d35-c2) (C1–C6 below). No schema or wire-format change; one person
action, one portal view and one agent CLI option are new. The live service, its state and Matt's
private files were not touched.

## What it does

**One signature admits the agent** (C1). Under Agents, "Connect an agent" asks for the agent's name
and starts the signed person action `invite_agent`. The text the passkey signs says a new agent of
that name may connect for the next 10 minutes, that it gets no authority, and that it can only ask.
Signing makes, in one transaction:

- a root of the person's own with `ops: ["derive"]` and nothing else (no objects, recipients,
  endpoints, accounts or writes, a pool of 0), ending 600 s later;
- under it, a single-use invitation for 600 s with **zero operations**, whose grant ends with
  that root.

This is D28-C2's admission (a self-root, then a zero-operation invitation) with one signature in
place of two, and no operator.

**The agent still asks** (C2). Enrolled, the agent has a session and nothing else. It asks for its
real scope with `request_access` (MCP) or `root.request`, and the request waits under Waiting like
any root request, with the exact text to sign. Its session outlives the short root: a known peer
may always ask.

**Single use, 10 minutes, one name** (C3). The name follows the peer-name grammar and must be free:
no known peer and no pending invitation holds it. It is checked at the challenge and again at
signing, so a name taken in between makes nothing. Revoking the short root under Grants
(`revoke_root`) closes an unused invitation; there is no separate cancel action.

**What the portal shows** (C4), once, to the device that signed: the code, the agent listener's
address and the gateway's certificate fingerprint, as a copyable invitation JSON in the shape
`bosun signed --invitation` already reads, plus commands to paste:

- `purser_agent.py --state NAME.json enroll --invitation invitation.json` (new: `--invitation`, in
  place of `--gateway`, `--code` and `--fingerprint`; `enroll` now refuses to overwrite an existing
  identity file);
- `python3 -m purser_mcp --identity NAME.json --task TASK` for an MCP client.

The address is the service's `remote_host:remote_port`, with the portal origin's host name in place
of a wildcard host (`0.0.0.0`, `::`), and an IPv6 host in brackets. The code is stored only as a
hash, and no view shows it again. The same action signed in the PC/Mac helper returns the same
invitation, addressed to the gateway the helper paired with.

**Agents** (C5). A read-only view, `GET /api/agents`: the person's invitations (pending, connected
or expired) and the agents holding live roots the person approved for them, with Revoke
(`revoke_root`). Disconnecting an agent's session stays an operator action.

**Checklist** (C6). "Connect an agent" is done once one of the person's live roots was requested by
an agent. It never blocks anything.

## Vulnerable controls

| Switch | Turns off | The test that sees it |
|---|---|---|
| `invite_agent_authority` (broker) | the invitation has zero operations | the agent invites a second agent |
| `invite_root_lingers` (broker) | the short root ends with its invitation | the root is still live after 10 minutes |

The proposal named a third switch, `portal_invite_unsigned`. The broker already refuses an unsigned
`invite_agent` (it verifies the signature itself), so existing switches cover it instead, run
against the new action: `unsigned_person_action` (model) and `portal_any_device_signs` (a running
service, where another key's assertion opens nothing).

## Result

- **23 model tests** in `tests/test_agent_invite.py`:
  - one signature, a derive-only root, a zero-operation enrollment that can only ask, then the
    person's own signature for its scope;
  - the invitation and its root ending together, a lapsed code, single use, revocation closing it;
  - names: taken, malformed, held by a pending invitation, taken between challenge and signature;
  - signatures: none, another person's;
  - the Agents list: only the person's own, only live roots an agent asked for;
  - the session outliving the short root; a restart; the journal;
  - the invitation's address for wildcard, loopback, specific and IPv6 hosts;
  - the agent CLI: `--invitation` or the three values, never both; never overwriting an identity;
  - both switches.
- **7 process tests** in `tests/process/test_connect_agent.py`, against a real service with
  software passkeys and `purser_agent.py` as its own process:
  - **End to end:** sign in the portal; the invitation names the service's own listener and pin;
    the short root in the database; the agent enrolls from the JSON; it can't read; its root
    request waits in the portal; the phone approves; Agents and the checklist show it; the journal.
  - The code shown once, kept only as a hash, working once.
  - Revoking the short root closes the invitation.
  - A taken or malformed name refused before signing.
  - Another key's assertion opens nothing, against `portal_any_device_signs`.
  - The helper's path, addressed to the gateway it paired with.
- One existing test changed with the behavior: the checklist's agent item is now available.
- Full gateway suite (`tools/checkpoint.sh gateway`, from a WSL-disk copy, serial): **1510 passed** in
  562.84 s, plus the TPM round trip run from the checkout (1 passed): **1,511** (1,481 before, plus 30).
- Flake-prone process files (`test_concurrency`, `test_crash`, `test_real_clock`, `test_push_service`),
  **three consecutive times**: **28 passed** each (37.11 s, 37.50 s, 50.97 s).
- Bosun was not rerun: no wire or invitation-format change; its last run (357 passed) is from the
  same day's checkpoint.
- **20 of 20 planted bugs caught** after a clean baseline, each restored byte for byte, aimed at:
  - the short root's operations and lifetime, the invitation's operations and window;
  - the name and grammar checks;
  - the Agents list: another person's invitations, a dead invitation shown pending, the person's
    own requests, revoked grants;
  - the invitation's address (wildcard host, IPv6), its pin and port;
  - the checklist;
  - the agent CLI's option checks, overwrite refusal and field names;
  - the helper's address and pin.
- The page's script was loaded in a browser with the views stubbed: no console errors; the Agents
  tab and the invitation dialog render. No test drives the page's own JavaScript.

## Limits

- **Not yet on a real phone or the fresh VM.** That's W10's phone checks and the golden path
  (slice 12).
- **The code is a bearer secret for 10 minutes.** Whoever enrolls first with it becomes that agent.
  It still gets no authority without the person's signature on its request, and the person sees
  the requester's name in what they sign.
- **The address assumes the agent can reach the portal's host name** when the listener binds a
  wildcard. An agent elsewhere needs the same network (Tailscale) as the phone.
- **The helper's page has no "Connect an agent" button.** The action works through it (tested), and
  `invite-client` stays for helper users.
- **An agent's session isn't removable by the person.** Revoking its roots leaves it able to ask
  again, which the person can decline; ending the session stays the operator's.
