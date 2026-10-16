# Gateway step 2 report — key-bound remote sessions

**2026-10-15.** Recommendation 2 of [review 62](../../docs/reviews/62-prior-art-delegated-authority.md): agents that don't share the gateway's machine, identified by a key instead of a connection. It's the first test of the gateway with remote agents.

## Result

200 tests pass, on three consecutive runs. 16 are new (`tests/process/test_remote.py`).

## How it works

- **Registration.** The launcher registers a session: a peer name and that session's Ed25519 public key. The gateway listens on TCP alongside its local sockets.
- **Challenge.** On connect, the gateway sends a random challenge for that connection.
- **Signed requests.** Every request carries a proof: the peer name, a sequence number that must keep increasing, and a signature. The signature covers a fixed prefix, the challenge, the sequence number, the peer, and **the exact bytes of the request as sent**.
- **Checks, in order:**
  1. the session is registered;
  2. the connection hasn't already spoken for a different session;
  3. the sequence number is new;
  4. the signature is valid.

  Only then is the request parsed, strictly, and handled as coming from that peer. From there everything is unchanged: handles stay bound to the peer, and every check, budget, and record works as before.
- **Revocation.** Revoking a session removes its key and closes its open connections at once.

**Why sign the exact bytes.** Signing the bytes as sent means the agent and the gateway never have to agree on how to re-encode JSON before checking a signature. That ambiguity (note 49) is avoided rather than handled.

## What was tested

| Attack | Result | Control |
|---|---|---|
| Use the victim's handle from the attacker's own registered session | `wrong_peer`; nothing written | — |
| Claim the victim's session, signing with another key | `bad_proof`; nothing written | `unsigned_remote` (claimed peer trusted, signature unchecked): **the forged write lands** |
| Replay the victim's captured signed request from a new connection | `bad_proof` | `no_replay_check` (signature omits challenge and sequence): **the eavesdropper reads the invoice** |
| Replay or reorder on the same connection | `stale_proof` | — |
| Swap the request under a valid signature | `bad_proof`; nothing written | — |
| Empty, all-zero, or truncated signature | `bad_proof`; nothing written | — |
| No proof; an unregistered session | Rejected | — |
| Switch sessions partway through a connection | `session_mismatch` | — |
| Duplicate JSON keys inside a signed request | Rejected | — |
| Use a session after it's revoked | Connection closed; new connections refused; nothing written | — |

The honest remote agent completed its work. Its writes and sends land in the same audit trail as local agents', each attributed to its session.

**Planted bugs.** Six bugs were planted in the remote-session logic:

- sequence numbers not checked;
- the challenge left out of what's signed;
- connections allowed to switch sessions;
- revocation leaving connections open;
- duplicate keys allowed inside signed requests;
- the signature check skipped when the signature is empty.

The first five were caught. **The last was missed at first.** The gateway itself was correct, because Ed25519 rejects an empty signature, but no test sent one. A new test with empty, all-zero, and truncated signatures now catches it.

## What it showed

1. **Proof of possession slots in without touching authority.** Identity changed from "which socket" to "which key". Handles, narrowing, budgets, recovery, and attribution needed no changes. That supports review 62's split: borrow identity from DPoP- and UCAN-style designs, and keep the gateway's own state for everything else.
2. **A per-connection challenge with a sequence number avoids clock trouble.** Replay protection doesn't depend on timestamps, so a remote agent's clock can be wrong without weakening anything. It fits D7's separation between authority deadlines and wall time.
3. **One connection speaks for one session.** Without that rule, an agent holding two keys could mix two sessions' requests on one connection, which would blur the record of which session did what.
4. **Testing found a gap in the tests, again.** As with the mail tool, a planted bug showed what the tests didn't cover, even though the gateway was right.

## Limits

- **No transport encryption.** The TCP connection is plaintext on loopback. Proofs stop forgery and replay but not eavesdropping. A real deployment needs TLS.
- **Key distribution is out of scope.** Here the harness generates a key and registers it. How a real launcher creates, stores, and hands over a remote agent's key, and protects it on the agent's side, is open.
- **Every remote request costs a signature check.** No performance numbers yet.
- **The broker is still single-threaded,** so a slow remote client can stall it as a local one could.
- **One gateway.** Tokens a remote tool could check without the gateway (review 62's recommendation 3) aren't built.

## Next

The remaining items from note 61's open questions:

- concurrency, which matters more now that clients can be remote;
- the human approval step (review 62's discharge pattern);
- tool adapters outside the trusted broker;
- a person answering the reader cards.
