# Gateway step 12 report — inviting remote agents

**2026-10-16.** Remote agents sign every request with a session key (step 2), over pinned TLS (step 8), and their keys survive restarts (step 10). But only the operator could register a session key, so every remote agent needed the operator. This step lets **whoever delegates** bring in a remote agent: they get a single-use code, and the agent enrolls with its own key. It also adds a command-line agent client for trying remote interactions by hand.

## Result

- **398 tests pass** on three consecutive full runs; 25 are new.
- **13 planted bugs:**
  - 11 caught as first written;
  - one caught after a test was added (below);
  - one is equivalent: removing it changes nothing, explained below.
- **Three new vulnerable builds** each let their attack through.

## How it works

1. **Invite.** An agent or person holding `derive` calls `agent.invite` with a new peer name and the bounds of the agent's grant. It gets back a code (192 random bits, stored only as a hash), open for 10 minutes by default and an hour at most, and the gateway's certificate fingerprint.
2. **Hand over.** The launcher passes the code and fingerprint to the agent, for example as environment variables.
3. **Enroll.** The agent checks the gateway's certificate against the fingerprint, makes its own session key, and redeems the code over TLS. The gateway registers the key under the name and creates the agent's grant as a **child of the inviter's**. The agent's key never passes through the inviter or the operator.

From then on the agent is an ordinary delegate. It shares the inviter's budget pools, and the inviter can revoke it.

## Tests

| Test | Result |
|---|---|
| A sandboxed service invites a helper; the real agent client enrolls over TLS | It reads the invoice; the taxes are `out_of_scope`; the service revokes it and its next call is `revoked` |
| The command-line client: enroll, then calls | Works. Its state file is owner-only (0600) |
| The gateway presents another certificate | The agent refuses to enroll, and the code stays usable |
| Someone who saw the code tries it after the agent enrolled | `invite_closed`; the real agent is unaffected. **On the `invite_reusable` control, their key replaces the agent's: they are now the helper** |
| An invitation naming an existing peer, person, session, or pending invitation | `name_taken`. **On the `invite_claims_names` control, an outsider enrolls as `worker` and uses `worker`'s leaked handle**, the very thing peer binding stops |
| A name taken between the invitation and enrollment | `name_taken` at enrollment |
| Wider objects, extra operations, a later deadline, or a deadline already passed | `not_narrower`. **On the `invite_wider` control, the helper reads the taxes, which its inviter can't** |
| An invitation after its time, withdrawn, or under a revoked inviter | `invite_expired`; `invite_closed`; `revoked` |
| Withdrawing someone else's invitation | `unknown_invite` |
| An unknown code, a short key, an uncertain clock | `unknown_invite`; `malformed`; `clock_uncertain` |
| A gateway crash between invitation and enrollment, and another after | Enrollment works, and the agent's handle works after the second restart |
| The helper's send | Counts against the inviter's shared budget |

## Planted bugs

Caught:

- **The code:**
  - a redeemed code working again;
  - invitations never expiring;
  - invitations of any length.
- **Names:**
  - naming any peer;
  - existing peers counted as free;
  - a name taken meanwhile still enrolling.
- **The inviter:**
  - a revoked inviter's invitation still redeeming;
  - bounds not narrowed;
  - anyone withdrawing an invitation.
- **Elsewhere:**
  - a session key of any length;
  - the agent skipping the fingerprint check;
  - `derive` accepting a deadline already in the past.

**The past-deadline bug survived at first.** Splitting `derive`'s checks so invitations could share them changed `expires_in <= 0` into a comparison with the clock, and no test tried a zero or negative deadline. A test now does.

**The equivalent one:** with redemption's own clock check removed, the inviter's liveness check refuses with the same `clock_uncertain`. The explicit check stays, so the order of checks reads as documented.

## Found along the way

**Two test files had the same name.** The process tests and the model tests were both `test_invites.py`, so the full suite couldn't collect either. That also made the first planted-bug run meaningless: every bug looked "caught" because collection failed. The process file is now `test_invites_wire.py`. The planted-bug harness now runs the unmodified tests first and stops if they don't pass. The step 10 and 11 runs used uniquely named files, so they weren't affected.

## Trying it by hand

`device/purser_agent.py` is a small client:

- `enroll --gateway HOST:PORT --code CODE --fingerprint HEX` enrolls;
- `call OP '{json args}'` sends one signed request;
- `repl` reads `op {json}` lines.

It uses the enrolled handle unless `--handle` says otherwise. It shares the wire code in `purser_person.py`, so copy both files together.

## Limits

- **The code is a bearer secret until it's redeemed.** Whoever redeems it first becomes the agent. Single use, the 10-minute default, and the agent seeing a refusal make that visible and short-lived, but the launcher must keep it out of logs and shared process lists.
- **Nothing proves what code the agent runs.** The invitation binds a name, a key, and bounds, not a program. That's attestation, which is still open.
- **The agent's key is a file.** `purser_agent.py` keeps it in an owner-only file, not in secure hardware.
