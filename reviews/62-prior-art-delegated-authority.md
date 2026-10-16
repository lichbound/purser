# 62. Prior art: attenuated credentials and proof of possession

**Research note, 2026-10-15.** [Note 61](../design/61-specification.md) names identity for agents running on other machines as the gateway's biggest open question. This note compares the closest existing designs, says what to borrow, and sharpens what is actually new here. Sources are listed at the end. Facts were checked against the current specifications on this date.

## The question

The prototype binds every handle to the socket the harness attached for that peer, so a stolen handle is useless. Across a network that binding is gone. What should replace it? And which other parts of the gateway already exist elsewhere and should be borrowed rather than redesigned?

## What exists

**Macaroons** (Birgisson et al., NDSS 2014). Bearer credentials built from a chain of HMACs. Anyone holding one can add *caveats* (restrictions) without contacting the issuer, but only the issuer can verify, because it holds the root key. A *third-party caveat* requires a *discharge*: a separate credential, bound to the original, issued by another party such as an approval service. Short-lived discharges can stand in for revocation lists.

**Biscuit** (now published under the Eclipse Biscuit name). Also a bearer token with offline attenuation, but signed with public keys (Ed25519 by default), so anyone with the root public key can verify. Restrictions are blocks appended to a chain, written in a Datalog language of facts, rules, checks, and allow/deny policies. Third-party blocks are signed by an external key. Each block's signature doubles as its revocation identifier. The specification doesn't mention proof of possession.

**UCAN** (1.0 specification). Delegation between principals identified by DIDs (`did:key`, typically Ed25519). Each token names an issuer (`iss`) who signs it and an audience (`aud`) who receives it. A chain must restate or narrow what it received, and the specification calls the chain a provenance log. *Invoking* a capability is a separate, signed request from the audience. A token is therefore addressed to a key rather than usable by whoever holds it. Capabilities are a subject, a command path such as `/crud/read`, and an optional policy. It also has expiry (`exp`, `nbf`), nonces with unique content IDs for replay protection, and a separate revocation specification.

**Sender-constrained OAuth tokens.** DPoP (RFC 9449, 2023) binds a token to a key pair the client holds: each HTTP request carries a signed proof, so a leaked token is useless without the private key, and replays can be detected. Mutual TLS binding (RFC 8705) does the same at the transport layer.

## How they compare with the gateway

| | Macaroons | Biscuit | UCAN | DPoP / mTLS | This gateway |
|---|---|---|---|---|---|
| Who can verify | Issuer only | Anyone with the root public key | Anyone | The resource server | The gateway only |
| Narrowing without the issuer | Yes | Yes | Yes (re-delegation) | No | No: derivation goes through the gateway |
| Stolen credential | Usable (bearer) | Usable (bearer) | Useless without the audience key | Useless without the client key | Useless without the connection |
| Revocation | Short-lived discharges, or a list | Revocation IDs, checked against a list | Revocation records | Token lifetime, issuer state | Immediate, at the next check |
| A budget shared across a whole delegation tree | No | No | No | No | **Yes** |
| Outcome accounting (intent, uncertain, reconcile) | No | No | No | No | **Yes** |
| Works offline or across organizations | Partly | **Yes** | **Yes** | No | No |

**The pattern.** Token systems answer *who may do what*, and make the answer portable and checkable by others. The gateway answers *how much, whether it happened, and who did it*. Those questions need one place that holds the current state, and self-contained tokens can't carry it. A token can say "one message", but only a stateful verifier can make that one message across five children, three retries, and a crash.

## Recommendations

1. **Keep the gateway's own state as the source of truth.** Don't switch to self-contained tokens. Immediate revocation, shared budgets, operation IDs, and crash-safe outcomes all depend on it, and they're what this project adds. The cost is that every check needs the gateway to be reachable, which is acceptable for a gateway, since it performs the effects anyway.

2. **For remote agents, bind each task session to a key, the way DPoP and UCAN do.** The agent's session holds a private key. The task grant records the public key in place of today's socket binding, and every request carries a signature over that exact request plus a nonce and a time. The handle stays an opaque reference to gateway state. A stolen handle, or a stolen handle plus an old request, is useless without the key. This is the network equivalent of the property T1 already shows locally, and the existing operation IDs add replay protection on top. Prefer per-request proofs over mutual TLS: they survive proxies and reconnects, and they bind the proof to the specific request rather than just the channel.

3. **When a remote tool must check authority itself, give it a narrow, short-lived token.** Some tools will run outside the gateway's machine (note 50). For those, the gateway can issue a Biscuit-style public-key token for one invocation: exactly this tool, these arguments, expiring in seconds, addressed to that tool's key. The gateway remains the only issuer, and the token only carries a decision already made. That fits Biscuit or UCAN directly.

4. **Borrow the discharge pattern for human approval.** A Macaroons third-party caveat means "this needs a discharge from someone else, bound to this credential". That's the shape of note 44's exact-release step: an action outside a task's grant needs an approval from the person's device, bound to that exact request. Borrow the structure. Whether it uses Macaroon cryptography can wait.

5. **Don't adopt UCAN's fully decentralized model now.** Its strengths, verification by anyone and delegation across organizations without a central party, matter for several gateways trusting one another. One gateway on one machine doesn't need them. UCAN's description of its chain as a provenance log is close to what T4 already records, and it's the right reference if federation ever matters.

## What this sharpens about the project's novelty

Attenuated delegation, holder-bound credentials, and caveats are solved problems. The note shouldn't claim them. What the gateway adds, and none of these systems address:

- **Consumable budgets shared across a delegation tree,** enforced across children, retries, and crashes.
- **Effect accounting:** a durable intent before handoff, a final check at the boundary, "uncertain" as a first-class outcome that keeps its budget, and settlement only by the receiver's answer.
- **Effect interpretation:** the agent supplies structured fields, and the gateway renders the actual effect and reads it back before handoff (the mail tool).
- **Attribution tied to the effect itself,** so each stored version and each delivered message names the decision that produced it.

These are worth stating as the contribution. Identity and attenuation should be borrowed.

## Proposed next step

Prototype recommendation 2:

- Each agent session gets an Ed25519 key pair. Ubuntu's `python3-cryptography` package provides Ed25519; the standard library doesn't.
- The grant records the public key, and the server checks a signature, nonce, and time on every request over TCP.
- Rerun T1's stolen-handle attack and T2's replay attack over the network.
- Add a vulnerable control that accepts unsigned requests.

This would be the first test of the gateway with agents that don't share its machine.

## Sources

- Birgisson et al., [Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud](https://www.ndss-symposium.org/ndss2014/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud), NDSS 2014; third-party caveat and discharge details via the [`macaroon` crate documentation](https://docs.rs/macaroon) and [dCache's macaroon presentation](https://www.dcache.org/manuals/2016/presentations/20160411-dcache-ws-macaroons.pdf).
- [Biscuit specification](https://doc.biscuitsec.org/reference/specifications).
- [UCAN specification](https://github.com/ucan-wg/spec).
- [RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449).
- RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens.
