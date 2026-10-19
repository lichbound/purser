# Gateway step 31 report: settling, health, and the pane's first buttons (D28, phase 3)

**2026-10-19.** On a standing service, an uncertain effect shouldn't wait for someone to type `purser-admin reconcile`, and the operator should see a broken tool before an agent trips over it. D28's phase 3 makes settling happen on its own, adds health checks, and gives the operator pane its first buttons. As decision 4 set, those buttons can only stop or observe.

## What changed

- **Settling on its own.** The service runs `reconcile` at start and then every `settle_seconds` (default 60), exactly as the operator's command does. An uncertain mail send is looked up by its evidence copy (D26), and an uncertain HTTP request on an idempotent origin is resent with the same key, inside its window (D29) and only while its authority lives (D24). Nothing new is sent. `status` shows when it last ran, how many effects it has settled, and any error.
- **Health checks** (`purser/health.py`), at start and then every `health_seconds` (default 300). Each reaches a tool without performing an effect:
  - **Mail server:** STARTTLS with the certificate checked, then login and quit. It never sends `MAIL`, so nothing can be delivered.
  - **IMAP mailbox:** TLS, login, examine the evidence folder read-only, log out.
  - **HTTP origins** with a stored credential: TCP and, for https, a checked TLS handshake. No request is sent, so neither is the credential.

  Results are in `status.health`. A failure informs the operator and changes no authority. Either loop can be turned off with `0`, in `service.json` or with `--settle-seconds` and `--health-seconds`.
- **Expiry shown as Purser answers it.** The views show an approval past its window as `expired`, as `approval.status` already does, and likewise an unused invitation past its time. Nothing is rewritten.
- **The pane's buttons** (`POST /api/act/<action>`):
  - **Settle now:** `reconcile`.
  - **Open pairing:** for a person. The code shows once, at the top of the page. For a person who already has a device, it starts the recovery wait instead (D20).
  - **Emergency stop:** revoke one root grant, or all of them, with everything under each. It needs "stop" typed.
  - **Revoke an agent's session:** it needs the agent's name typed.

  Each needs the sign-in cookie, a localhost Host, an `Origin` naming the pane itself, and `X-Purser-Pane: act`, a header a form on another site can't send. The service journals each action as the operator's. No button can start an effect or touch a credential; credentials, recovery, documents and restarts stay in the CLI. The badge reads "observe & stop".
- **The lab's web service** now treats a request whose `Idempotency-Key` is still being answered as the same request: it waits for the first answer and replays it, as real services do. Without that, a background resend arriving mid-request counted as a second effect in the lab only.

**Vulnerable controls (tests only):** `pane_no_origin_check`, which takes an action without checking its Origin or header.

## Result

- **729 tests pass** (16 new). One full run (382 s), and the process tests three more times (270 each). Bosun's suite wasn't rerun: nothing it uses changed.
- **New tests:**
  - **The service's own loops:** an uncertain request settles without anyone asking, observed in the effects view and the web service's log (one effect), with no operator `reconcile` in the journal. Health checks reach a live origin and report a dead one, with no request in the service's log.
  - **Against the lab's mail server and mailbox** (`tests/test_health.py`): both are reached with nothing sent and the folder examined read-only; a wrong password and a wrong certificate both show as unhealthy, the latter with no login attempted.
  - **The pane:**
    - an action needs the cookie;
    - another site can't press the buttons, whether by a wrong Origin or a missing header;
    - emergency stop takes the typed word, and the agent finds itself revoked;
    - stop everything;
    - revoking a session takes the agent's name;
    - settle now and open pairing work and are journaled;
    - an unknown action is refused.
  - **Expiry in the views:** an approval and an invitation past their time (`tests/test_operator_views.py`).
- **Seen in a browser** on a demo service: settle now, then open pairing, with the code shown once at the top. Two fixes came from it:
  - the pairing form was rebuilt by the 2-second refresh, losing what was typed;
  - the result notice sat below the page.
- **Planted bugs: 12, all caught:**
  - the loops never started;
  - a health check sending mail;
  - opening the mailbox writable;
  - sending an HTTP request;
  - not checking certificates;
  - the Origin unchecked;
  - the header unchecked;
  - stop without the typed word;
  - session revocation without the name;
  - an action without sign-in;
  - an approval's expiry hidden;
  - an invitation's expiry hidden.

## Limits

- **Settling can only settle what has evidence.** Mail without an IMAP copy, or HTTP to a non-idempotent origin, stays uncertain, as it should. The pane shows it held.
- **Health checks log in.** The mail server and mailbox see a login every 5 minutes. Set `health_seconds` higher, or to 0, if that's unwelcome.
- **A typed confirmation guards against slips, not attackers.** The protection against another site is the Origin and header check.
- **The pane still runs from a terminal** (`purser-admin pane`), not as a systemd unit, and its token changes with each start.
