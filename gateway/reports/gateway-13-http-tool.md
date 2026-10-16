# Gateway step 13 report — the HTTP tool, with credentials the agent never holds

**2026-10-16.** Most tools an agent uses are HTTP APIs, and today the agent usually holds the API key itself. A prompt-injected agent can then leak it or use it beyond its task. This step adds an HTTP tool:

- grants name the **endpoints** an agent may call;
- the gateway makes the request and adds the **credential**, which the operator stores and the agent never sees;
- everything Purser already does for mail applies: budgets, approvals, operation IDs, and uncertain outcomes.

## Result

- **438 tests pass**: three consecutive full runs at 437, and a fourth after one more test was added. 40 are new.
- **16 planted bugs:**
  - 14 were caught as first written;
  - one was caught after a test was added (below);
  - one is equivalent: removing it changes nothing.
- **Three new vulnerable builds** each let their attack through.

The tests run against a local web service that records every request that reaches it, credential included. Each test checks what the gateway really sent.

## How it works

| Part | Rule |
|---|---|
| **Endpoints** | `METHOD scheme://host[:port]/path`. A request matches if method, scheme, host, and port are equal and the path is the endpoint's or lies under it **at a segment boundary**. A child grant's endpoints must lie under its parent's |
| **URLs** | Absolute, ASCII, no user or password, no fragment, no backslash; no `.`, `..`, or empty segments; no percent-encoded `.`, `/`, or `\`. Plain `http` only to loopback |
| **Headers** | The agent may send `Content-Type` and `Accept`, nothing else. The gateway adds the credential and `Idempotency-Key: <decision ID>` |
| **Responses** | Status, three headers, and up to 64 KB of body, with the credential replaced by `[redacted]`. The token in `Bearer <token>` is redacted on its own too |
| **Redirects** | Never followed. The agent sees the 3xx |
| **Outcomes** | A refused connection is `failed` and costs nothing. Any response is `accepted`. No response is `uncertain` and keeps its budget |
| **Reconciling** | An uncertain request is resent with the same `Idempotency-Key`, but only to an origin the operator marked as honoring it |

## Tests

| Test | Result |
|---|---|
| A sandboxed agent (no network of its own) creates an invoice through the gateway process | The service gets the credential and an idempotency key; the agent gets the response |
| The service echoes the credential back | The agent sees `[redacted]`. **On the `leak_credentials` control, the agent reads the key** |
| The agent sends `Authorization`, `Host`, `X-Api-Key`, `Cookie`, or a header with a line break | `header_not_allowed` or `header_injection`; nothing reaches the service |
| `/v1/invoices-admin`, `/v1/customers`, the wrong method, outside `GET /v1/` | `out_of_scope` |
| `../..`, `./`, `//`, `%2e%2e`, `%2F`, `%5c` | Refused. **On the `loose_paths` control, all six reach the service with the credential** |
| A user, password, fragment, backslash, `ftp:`, or plain `http` to a remote host | Refused |
| The service redirects to another origin | The agent gets the 302. **On the `follow_redirects` control, the other origin receives the credential** |
| The same operation ID twice; then with a different body | The first response again, one request sent; `replay_mismatch` |
| Six requests against a budget of five | The sixth is `budget_exhausted` |
| The service is down | `failed`; the budget is untouched |
| The service answers too late | `uncertain`; the budget stays reserved; the request did arrive |
| An uncertain request, then a gateway crash, then reconciling | Resent once with the same key, answered as a replay: **one effect**. The agent's repeat returns the response |
| The same, where the origin doesn't honor keys | Never resent; stays uncertain |
| Deriving a child with a wider path, another method, a look-alike prefix, another host, or a malformed endpoint | `not_narrower` |
| A person approves one `DELETE` outside the agent's endpoints | Sent once. A different invoice under that approval is `approval_mismatch`, and a second use is `not_approved` |
| An approval for an endpoint the person's own grant doesn't cover | `out_of_scope` |

## Planted bugs

Caught:

- **Paths:**
  - prefix matching without a segment boundary;
  - encoded dots and slashes allowed;
  - dot segments allowed.
- **Requests:**
  - any agent header;
  - unchecked header values;
  - plain `http` anywhere.
- **Credentials:**
  - only the whole credential redacted;
  - no idempotency key.
- **Outcomes:**
  - a refused connection counted as uncertain;
  - resending where keys aren't honored;
  - a repeat returning no response.
- **Scope:**
  - derive widening endpoints;
  - the method ignored when narrowing;
  - scope ignoring the method;
  - an approver who needn't cover the endpoint.

**The approver one survived at first.** No test asked a person to approve a request their own grant couldn't make. A test now does.

**The equivalent one:** dropping the password check. A URL with a password also has a user part, even an empty one, and an `@`, and both are refused already.

## Limits

- **Not tried against a real API.** The service here is local and plain `http` on loopback. Against a real API, `https` with certificate checks is the only option the tool allows.
- **Credentials are stored in plain text** in the gateway's database. Encrypting them at rest, or keeping them in a secrets manager, is outside this step.
- **Redaction only catches the credential as stored.** It catches the whole value and its long parts, so a service that echoes the token in another encoding, such as base64, would leak it. The gateway can't recognize every transformation.
- **A response is still the service's word.** It goes back to the agent unchanged apart from redaction. If it contains instructions aimed at the agent (prompt injection), the gateway doesn't stop them. What it guarantees is that the agent can't act beyond its grant, whatever it reads.
- **Hostnames are resolved when the request is made.** Whoever controls the DNS of a granted host can point it elsewhere. Over `https` the certificate check still has to pass for that hostname, so the credential can't be redirected unnoticed.
- **Connecting happens under the broker's lock**, bounded by the timeout (5 seconds by default), so a slow-to-connect service delays other requests that long.
