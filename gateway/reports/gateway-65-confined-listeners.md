# Gateway step 65: both network listeners in sandboxes of their own

2026-12-23. [D33-C6](../../docs/decisions.md#d33-c6) and [D33-C7](../../docs/decisions.md#d33-c7), closing W13(c).
No schema change, and no change for agents, phones or configuration. The live service, its state
and Matt's private files were not touched.

## Why

The process that takes bytes from the network was the one that holds everything: grants, budgets, credentials and the
Locker's key. A flaw in TLS or HTTP parsing there would have been a flaw in the gateway itself
([review 68](../../docs/reviews/68-copilot-review-and-triage-2026-12-23.md)). Another process alone wouldn't have
helped: under the same user it could still open the operator socket, the state files and the Locker.

## What changed

**Two sandboxed processes face the network.** `portal_web.py` does the portal's TLS, HTTP, Host and Origin checks, size
limit and page files. `agent_front.py` takes agents' connections, does TLS and copies bytes; it reads none of them.
Both check that the source is on a private network first. Neither imports gateway code beyond the frame format and the
network rule.

**Bubblewrap confines each one**, as it does the lab's hostile agents: a read-only `/usr`, a private `/tmp`, no network,
and none of the gateway's files, processes, home, `/etc` or `/run`. The service opens each port itself and hands over
the listening socket. That works from inside an empty network namespace, where nothing can be dialled. The certificate
and key go over the channel. Before a connection reaches it, each process reports its namespaces and its root
directory, and the gateway refuses one that shares any with itself.

**The gateway decides everything, as before.** Its side is `fronts.py`:

- **The portal's channel** takes the 21 requests the page makes, by exact name, each with a number that only rises, a
  session token, a view's `?id=` and the body as text. There is no field for a person or a device. Sessions, passkeys,
  views and decisions stay in `portal.py`, which checks the token on each request. At most 64 are in progress.
- **The agents' channel** takes one message: a connection has arrived. The gateway makes a socket pair, keeps one end
  and sends the other; it never accepts a descriptor. The rest is the code that was there: challenge, proofs, pairing,
  invitations, limits, and the sign-in deadline, which still counts the TLS handshake.
- **Anything else ends that sandbox**, and a new one starts.

**When one ends,** it starts again after 1 second, then at doubling waits up to 30. The port stays open, so a phone's
request waits. Portal sessions survive, since the gateway holds them. Agents' connections drop and they reconnect;
nothing is sent twice.

**When one can't start,** its listener is off, the rest of the gateway runs, and `check` fails with the reason. There is
no other way to run it, in the service's settings or its commands. `upgrade` runs `check`, so on such a machine it puts
the old release back. `status` has `listeners`, the operator pane a chip, and the service's log each restart.

`broker_server.py` still accepts and does TLS in its own process when the lab runs it alone. The service passes it a
bound socket, which turns that off.

## Built differently from the approved design

- A portal request's body crosses as text and is parsed in the gateway, not as a parsed object. A parser on each side
  could disagree about odd input (depth, long numbers), and a stranger could then have ended the web server at will.
- The web server's count of refused sources, and each process's report of its confinement, are messages of their own.
- A renewed portal certificate is picked up within about a second, not at the next connection.
- One commit, not two: the two share `fronts.py`, and splitting it afterwards would have left a state no one had tested.

## Vulnerable builds

| Switch | What it removes | Seen by |
|---|---|---|
| `front_unconfined` | The sandbox | A taken-over listener lists the state directory and opens the operator socket |
| `front_host_network` | The empty network | It connects to another service on the machine |
| `front_falls_back` | No fallback | A listener answers though its sandbox can't start |
| `portal_channel_any_op` | The list of requests | The web server creates a document, as the operator |
| `portal_no_session`, `portal_other_persons_view` (step 47) | Who it is comes from the session alone | The web server names a person and gets their view |
| `agent_front_names_peer` | Who it is comes from a signature alone | An unsigned request reads an agent's document |

## Tests

`tests/process/test_confined_listeners.py` puts an attacker in each listener's place: `testsupport/hijacked_front.py`
runs in the real sandbox with the real descriptors and does what the test says. It looks for a way out, sends the
gateway anything, passes on an agent's real request, changes it and repeats it, and ignores being told to stop.
`tests/test_fronts.py` has the channels' rules, the closed-sandbox check and the relay. The portal's own tests kept
their assertions and now go through the real sandbox; the renewal test waits for the new certificate.

### Planted bugs

26 of 28 caught, five of them only after a test was added or sharpened (a person believed in `Portal.answer` in two
places, half of a renewal read, the count of refused sources after a restart, and the relay holding too little for a
slow agent). The two that survive change nothing that can be seen:

- **Killing only `bwrap`, not the sandbox's first process as well:** the kernel nearly always ends the second with the
  first. The lab has seen it miss under load, so the gateway doesn't rely on it.
- **Handing over a connection the gateway has already refused:** the agent's side is closed either way.

## Result

In a cloud container (Python 3.12, Bubblewrap 0.9), 2026-12-23, one full run of each suite:

- **Gateway:** 1,847 of 1,848 tests passed. The other, a new test of the agents' relay, closed the gateway's end while
  the TLS handshake was still finishing, which ends a connection by design. The test now waits for the handshake, and
  passed 60 times in a row. The four flake-prone files passed three times in a row. The full suite was not run again.
- **Bosun:** 420 of 422 passed. The two that failed, on the cap on forks, always fail in that container.

**WSL checkpoint**, later the same day, on commit `4a9a1b2`: **1,848 gateway tests** passed, the TPM round trip passed, the
four flake-prone files passed three times (28 each), and **422 Bosun tests** passed. GitHub Actions passed on `main` at that
commit too.

### On a VM, 2026-12-23

Commit `84b5070` on the setup trial's Ubuntu 26.04.1 VM, under its systemd service, with no AppArmor or unit change:

- `check` went from 22 ok to 23, none failing, with both listeners in their own sandboxes.
- The portal answered another machine over its Tailscale name with its real certificate. The agents' port completed
  TLS 1.3 with the pin `status` shows, refused TLS 1.2, and answered a wrong invitation code `unknown_invite`.
- Each listener's `bwrap` was killed. Each answered again in about 1.1 s, with one restart counted and logged, and
  nothing of the old sandbox left.
- After a reboot both came back with no restart and no AppArmor denial. The agents' port answered at the first look,
  about 9 s after boot. The portal did not, and did by 15.6 s; the cause was not looked into.
- The portal took up a real renewal, with a new serial, without a restart.

- From his phone's portal Matt invited an agent and approved its request to read one document. The agent, on another
  machine, read it, and was refused another (`out_of_scope`).
- The agents' listener was killed while that agent read in a loop. It got one lost reply, and its next read, 1.1 s
  later on the same client, succeeded.

Not covered there: a listener killed during an effect, or the portal's during an approval. One snag outside this step: `purser-admin snapshot`
into `~/.purser/snapshots/` fails with `no_parent` on a new install, which has no such folder yet (fixed in [step 66](gateway-66-people-and-agents.md)).

## Limits

What someone who takes over a listener **can** still do:

| | The portal's web server | The agents' listener |
|---|---|---|
| Read what passes through it | **Yes:** what signed-in people open while it is theirs | **Yes:** requests and replies, including new credentials and one-time codes |
| Act with a session or handle it has seen | **Yes,** to read what that person can and to change that phone's notices, until the session ends. A decision or an action needs a passkey | No: each request is signed over the gateway's challenge |
| Show something false | **Yes,** so it can collect a signature for one thing while showing another | **Yes:** replies aren't signed |
| Put its own key in at enrollment | **Yes,** unless the fingerprints are compared | **Yes,** for an agent enrolling then |
| Keep the certificate's key | **Yes:** renew it | **Yes:** a new certificate, and every agent pins it again |

- The gateway still parses agents' frames, the bodies the portal passes on, and new passkeys' data.
- The sandboxes share the machine's kernel, and have no memory or processor limit.
- Someone who keeps ending a listener keeps it off for up to 30 seconds at a time.
- **Ubuntu 24.04:** its AppArmor rule for Bubblewrap hasn't been tried under the service's `NoNewPrivileges`. On 26.04
  it works ([above](#on-a-vm-2026-12-23)).
