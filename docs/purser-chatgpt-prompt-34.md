# Prompt for ChatGPT: Purser steps 34–35, the Locker and the account registry (D30)

Attach these files from the repository:

- `AGENTS.md` (read all of it: the invariants, the vulnerable-build and planted-bug discipline, the testing policy, the schema-change convention)
- `SPEC.md`, `gateway/protocol.md`, and the D26–D30 rows in `docs/decisions.md`
- `gateway/purser/`: all of it, especially `broker.py`, `migrations.py`, `http_tool.py`, `smtp.py`, `service.py`, `admin.py`, `operator_views.py`, `pane.py`
- `gateway/tests/`: at least `test_migrations.py`, `test_idempotency_window.py`, `test_http.py`, `test_mail_evidence.py`, `tests/process/test_service.py`, `tests/process/test_operator_pane.py`, `tests/process/test_sdk.py`, `tests/process/test_mcp.py`
- `gateway/sdk/` and `gateway/reports/gateway-27-service.md` through `gateway-33-migrations.md`

Then paste everything below the line.

---

You've built Bosun slices 4–9, all in `Orchestrator/`. **This time you're working in the gateway itself, `gateway/`**: Purser's authority checks, the commit path, and its stored state. That's where the invariants in `AGENTS.md` live, so they bind every line. **If a change would weaken one, stop and say so in the report instead of making it.**

Claude has just finished:
- **step 33**, versioned schema migrations in `purser/migrations.py`;
- the reviews of your slices 8 and 9.

Purser runs as a standing service on Matt's PC, and real agents use it: Claude Code through MCP, and the expense filer against Stripe's test mode.

Matt decided **D30**. Build it as two gateway steps, in order:
- **step 34, the Locker;**
- **step 35, the account registry.**

Claude stays out of `gateway/` while you work. Don't edit `Orchestrator/` beyond what the SDK change below requires.

**How to hand back.** Work in the repository, not a copy. Finish everything before you stop:
- both reports;
- `SPEC.md` and `gateway/protocol.md` exact;
- the README handoff block;
- one full run, then `tests/process/` three times in a row, then Bosun's suite once against the result;
- planted bugs on the risky lines.

Commit each step separately, with explicit paths, in the commit format `AGENTS.md` gives. Claude will review.

## Ground rules

- **Never touch Matt's live service**: `~/.purser/service`, its socket, its systemd unit, its database. Tests start their own service on a temporary directory (the `Running` helper in `tests/process/test_service.py`).
- **Never read or print** `~/.purser/icloud.json`, `~/.purser/gemini.json`, `~/.purser/mcp/*`, `~/.purser/filer/*`, or any credential. The import of `icloud.json` is a command Matt runs.
- **Never enter a real API key or password.** Tests use synthetic values.
- **Schema changes are appended migrations** in `purser/migrations.py` (3, 4, ...): additions only, each in its transaction, never editing migrations 1–2. Save a state database written by step 33's own code as `tests/fixtures/state-step33/` (the same way `state-step32` was made: `git archive 699510a`, run with its own `purser`). Prove step 34 and 35's migrations on it and on the older fixtures.
- **Every protection gets a named switch** in `VULNERABILITIES` (or the service's set) that removes exactly it, plus a test that the attack fails on the real build and succeeds on the switch.
- **Process tests observe from outside:** the web service's log, the mail server's log, the state database on disk, and what an SDK agent can and can't do.

## D30, which you implement

**The Locker.** Credentials are encrypted at rest with envelope encryption:
- **The data key** (AES-256-GCM, from `cryptography`) encrypts each credential. It's stored only wrapped, by a key-encryption backend.
- **The TPM backend** for Matt's service: a non-exportable RSA key in Windows' TPM, through the **Microsoft Platform Crypto Provider** (CNG/NCrypt), created once per state directory under Matt's Windows user, and used to wrap and unwrap the data key with RSA-OAEP.
  - WSL can't reach the TPM directly, so a small **Windows helper** does the TPM operations, run from WSL through interop (`powershell.exe` with a script in `gateway/locker/`, or a tiny program you build). Data passes on stdin/stdout, base64, never on a command line. The helper only wraps and unwraps a key; it never sees a credential.
  - **Prove it first:** start step 34 with a short spike showing that the helper creates a TPM key, wraps, and unwraps from WSL on Matt's machine. TPM 2.0 is present and ready. If it can't work, stop and report why, rather than falling back silently.
  - Its test runs only where a TPM and interop exist, and is skipped elsewhere with the reason stated.
- **A file backend** for tests and the lab: a key file in the state directory, owner-only. It's the only backend the test suite needs. It's chosen explicitly in `service.json` (`"locker": "tpm"` or `"file"`), with `"tpm"` the default for a service. The backend interface is replaceable: a person-present Touch ID backend may come later.
- **Credentials:**
  - versioned: rotation adds a version, and the old version is kept only to redact answers to requests sent with it (step 22's rule);
  - revocable: a revoked credential refuses its effects, with an explicit reason;
  - decrypted only at the moment of use, and never journaled, shown, returned to an agent, or written to a log.
- **The data key lives in memory only** while the service runs. A service that can't unwrap it starts, but refuses effects that need a credential, says why in `status` and the pane, and changes no authority.
- **Health is per account.** Step 31's checks move from origins to accounts.
- **Existing credentials move into the Locker** in a migration. The plaintext `http_credentials` table keeps no secret afterwards: overwrite the value column, and say how in the report. Remember that SQLite free pages can retain old bytes, and that the step 33 backup copies hold plaintext. State what an operator should do with those copies; don't silently delete them.

**Accounts** (step 35):
- **Names** are `owner/label`: `matt/stripe-test`, `matt/icloud-mail`, `service/gemini`. A **kind** is either an HTTP origin, or a mail server plus its evidence mailbox. Each account has one current credential in the Locker.
- **Person accounts** are usable only under grants rooted in their owner, and only when the grant names them.
- **Service accounts** carry an operator-set **policy**:
  - who may use it: everyone, or listed people;
  - for which operations and endpoints;
  - a shared budget, which is a pool, like the ones grants already use.

  The operator manages service accounts and policies **through `purser-admin` only**, never the pane.
- **Who adds person accounts:** until person-signed actions (D28 phase 4), the operator adds a person's account on their behalf with `purser-admin`, journaled with the owner and marked interim. Design the record so a person's signed action can replace that later.
- **Grants gain `accounts`.** Derived grants and invitations only narrow it. A grant may name a service account only if its policy covers the grant's person. Every grant in the chain must stay live, as always.
- **Resolution, when a request names no account:**
  1. the grant's single named account for that origin;
  2. else a service account whose policy covers this person and this exact request;
  3. else deny, with **the same answer as any out-of-scope request** (invariant 10).

  The account actually used is recorded in the decision, for both mail and HTTP.
- **Migrating today's credentials:** each existing HTTP credential becomes a **service account** whose policy is "everyone, that origin's endpoints". That keeps today's behavior exactly; say so in the report. Today's mail config becomes a mail account owned by the person the operator names on import.
- **`purser-admin`:**
  - `account add|list|rotate|revoke|policy`;
  - `account import-mail --owner matt --from ~/.purser/icloud.json`, which reads the file inside Purser, never printing it, after which Matt deletes the file himself.
- **Views and the pane:** `view.accounts`, and an Accounts area in the pane, read-only. It shows names, kinds, owners, policies, credential version and status, and health; never a secret.
- **The SDK and the MCP server** gain an optional `account` on HTTP and mail requests. Keep them working unchanged when it's omitted.
- **Idempotency windows (D29)** move from the origin's credential to the account.

## Decisions D30 didn't make

Make the smallest choice consistent with D30, and **list each one in the report under "Open choices for Matt"**:
- how a mail account binds to a grant;
- the exact grant field names;
- the wire shape of `account`;
- whether `http.send`'s fingerprint includes the account (it should, so an approval names its account);
- the TPM key's name and storage scope.

Don't make product decisions beyond D30 (OAuth, more providers, person-signed account actions). Put them under "Requests".

## Tests to include, at least

- **The Locker:**
  - a credential is unreadable in the database file and in any journal or log;
  - rotation redacts with the version sent;
  - revocation refuses effects;
  - a wrong or missing data key refuses effects, without crashing and without granting anything;
  - the file backend's key file is owner-only;
  - a TPM round-trip test, skipped where unavailable;
  - planted bugs such as plaintext stored, a credential in a log, a key file world-readable.
- **Accounts:**
  - a person account used outside its owner's grants is refused, with the same denial as an unknown account;
  - a grant can't name another person's account;
  - derive and invite only narrow accounts;
  - a service account is used only within its policy (who, endpoints, budget), and its shared budget holds across people;
  - resolution follows its three steps;
  - the decision records the account;
  - today's credentials become service accounts with the same behavior (an old-fixture test);
  - the mail import works from a synthetic config;
  - an SDK agent and the MCP server work with and without `account`.
- **Migrations:** `state-step24`, `-27`, `-32` and `-33` all open with nothing lost or revived, as in `test_migrations.py`.

Write `gateway/reports/gateway-34-locker.md` and `gateway-35-accounts.md`, add both steps' rows to `gateway/README.md`, and replace the README's handoff block.
