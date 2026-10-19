# Gateway step 30 report: watching a running service (D28, phase 2)

**2026-10-19.** Purser runs as a standing service, and real agents now act through it: Claude Code over MCP, and the expense filer against Stripe. Until now, the only way to see what they did was to read the journal by hand. D28's phase 2 adds the operator's read-only views, a live feed in the terminal, and a read-only web pane on localhost. Matt decided the pane listens on 127.0.0.1 with a login token (decision 3), and that from the browser the operator may only observe until phase 3 adds stop buttons (decision 4).

## What changed

- **Read operations on the operator socket** (`purser/operator_views.py`), each selecting named columns, never `*`:
  - `view.journal {after, limit}`: entries after a cursor, up to 500 at a time.
  - `view.grants`: every grant with its parent, holder, bounds, time left, status (active, revoked, expired, or clock uncertain, checked along its chain), and each pool's limit, held and spent.
  - `view.effects`: every send and write with its status and reservation, plus the receipt, the service's answer, and evidence from the journal.
  - `view.approvals`: every approval with its request summary.
  - `view.agents`: remote sessions, people, devices, invitations, and recoveries.
  - `status` gains counts: grants, roots, held effects, pending approvals, denials.

  A grant's token (its handle), a session's or device's key, an invitation's code hash, and a credential's value are never selected.
- **`purser-admin watch`**: a live feed, one readable line per journal entry, for example `d-0023  mail  claude-notes -> you@example.com: 'Summary: ...'`. `--once` prints what's there and stops. `grants`, `effects`, `approvals` and `agents` print the views as JSON.
- **`purser-admin pane [--port 8760]`**: the read-only operator pane (`purser/pane.py`, with `pane_assets/`). It has seven areas, refreshing every 2 seconds: a status bar (uptime, clock, mail, counts, pin) and the Activity, Grants, Effects, Approvals, Agents and Denials tabs. Grants are drawn as a tree with budget bars.
  - **Signed in by a one-time link:** a random token per start. The link sets a cookie (`HttpOnly`, `SameSite=Strict`), and without it every path, page or API, gets `401`. *Replaced in step 32:* cookies are scoped to a host, not a port, so other localhost servers received it; the token now travels in a header.
  - **Localhost only:** it binds 127.0.0.1, and answers only `Host: localhost`, `127.0.0.1` or `[::1]` on its port. A page on another site that rebinds its name to 127.0.0.1 gets `403`.
  - **Read-only:** GET only. `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD` and `OPTIONS` get `405`.
  - **Agent text stays text:** subjects, URLs and names come from agents, so the page builds every value with `textContent`, never HTML. The Content Security Policy allows only the pane's own script and style, plus `Cache-Control: no-store`, `nosniff`, `no-referrer`, and no framing.
  - **No new authority:** it reads the same `view.*` operations as the CLI, so it's no new route to authority.

**Vulnerable controls (tests only):**
- `operator_reads_tokens` (service): the grants view includes tokens;
- `pane_no_token`: anyone is served;
- `pane_any_host`: any Host header is accepted.

## Result

- **713 tests pass** (15 new). One full run (344 s), and the process tests three more times (259 each). Bosun's suite wasn't rerun: nothing it uses changed.
- **New tests** (`tests/process/test_operator_pane.py`, 15), run against a service with an enrolled agent, one HTTP effect and one denial:
  - the views match what happened;
  - no handle or credential reaches the operator, in any view or the journal;
  - the journal pages from a cursor;
  - `watch` prints a line per entry;
  - signing in takes the printed link, with the cookie's flags and the security headers;
  - nothing is served without the cookie;
  - another Host name gets nothing;
  - the pane changes nothing (`405`, and the journal unchanged);
  - it listens on loopback only;
  - it needs a running service;
  - its script never writes HTML.
- **Seen in a browser** (the desktop app's built-in browser, against a demo service with a mail subject of `<img src=x onerror=alert(1)><script>…</script>`):
  - every tab rendered;
  - the subject showed as text and nothing ran;
  - the console stayed empty, so the CSP blocked nothing the page needs.

  One fix came from it: table cells broke words mid-word.
- **Planted bugs: 10, all caught:**
  - tokens selected;
  - the Host check off;
  - the sign-in check off;
  - the cookie without `HttpOnly`;
  - binding all interfaces;
  - `POST` served;
  - no CSP;
  - `watch` missing HTTP effects;
  - accepted effects shown as released;
  - the script writing `innerHTML`.

## Limits

- **The journal has no timestamps** (slice 7 noted it too). The feed shows order, not time. A durable time per entry would come with its own rules for an uncertain clock.
- **Polling, not streaming.** The pane asks every 2 seconds, and `watch` every second. That's fine for one operator.
- **One token per pane start.** Restarting the pane signs everyone out. The pane isn't a systemd unit yet; `purser-admin pane` runs in a terminal.
- **Read-only by design until phase 3.** It has no buttons yet; settle now, open pairing and emergency stop come with background settling.
- **Bosun's runs aren't in it.** The Bosun runs pane needs Bosun on the service (slice 8).
