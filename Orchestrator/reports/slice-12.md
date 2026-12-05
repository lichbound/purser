# Bosun slice 12: `bosun golden` and the upgrade guide

**2026-12-02.** The last slice of the golden path, [D34](../../docs/decisions.md#d34) as amended by
[D35(7)](../../docs/decisions.md#d35), with Matt's choices in
[D34-C1](../../docs/decisions.md#d34-c1) (6)–(9). This slice delivers one command that goes from a
fresh install to one Bosun report and its one email, plus the user-facing
[upgrade guide](../../gateway/service/UPGRADING.md) and a rehearsal of it. Bosun still imports no
Purser code. Nothing under `gateway/purser/` changed. No live service, identity, credential or
system setting was touched.

**Status:** built and tested in WSL against a real signed-mode service. **The VM run passed on
2026-12-05** (see "VM results" below), after fixes released as `v0.60.1` and `v0.60.2`. That run is the evidence D35(7) asks for, and the first real-TPM, real-systemd run of
step 59 (see "On the VM" below).

## Delivered

- **`python3 -m bosun.golden --person P --inbox ADDRESS`** (D34-C1(6)) is resumable. Each stage
  checks the gateway for what is already done, does what it can, and stops with the exact commands
  for anything that needs Matt. Progress is kept in `~/.bosun/golden/progress.json` (0600). It
  never runs sudo, never opens a credential file (it passes only the path), and talks to Purser only
  through `install.sh`, the operator CLI and the wire protocol. The stages:
  1. **preflight:** Linux and Ubuntu 24.04 (26.04 too, since `v0.60.1`), a release tag, a clean checkout, bubblewrap, the TPM
     openable (`tss`), Tailscale up with a name, and linger on. Each missing item comes with its
     command.
  2. **the hermetic mailbox** (hermetic only): a user service.
  3. **install:** `install.sh`, with `PURSER_INIT_ANSWERS` set to the `linux-tpm` Locker, the
     Tailscale portal, an agent port on 127.0.0.1, and explicit caps whose envelope names only the
     inbox, the never-deliverable `approval-required@bosun.invalid` and, with `--model`, the one
     Gemini endpoint. It refuses state it didn't write.
  4. **the first person:** `purser-admin person add`, run interactively. Matt makes the passkey in
     the portal and compares fingerprints.
  5. **the mail account:** `account import-mail` under a fixed operation ID, approved on the phone.
  6. **the Gemini key** (real only): `credential set`, typed by Matt.
  7. **connect:** the "Connect an agent" invitation JSON, pasted in. It must name this gateway's
     certificate.
  8. **setup:** `bosun.signed`, approved on the phone.
  9. **one report:** its email approved on the phone.
  10. **evidence:** written to `evidence-MODE.json`, from the gateway's views and the mailbox's log.
      The path fails unless the person holds every root, the mail effect was accepted, and (for the
      hermetic run) the mailbox received the report for the inbox.
- **Hermetic first, then `--real` on the same install** (D34-C1(7)). The hermetic run uses
  `bosun.golden_sink`: a loopback STARTTLS SMTP and TLS IMAP server with its own certificate and a
  random password. It requires a login, keeps every message in `messages.jsonl`, and answers
  Purser's delivery check. The analysts run without a model. `--real --mail-config PATH --model
  NAME` revokes the sink's account (two mail accounts would be ambiguous), imports the real one,
  stores the Gemini key, connects a second agent (`bosun-real`) and sets it up with typed Gemini
  (slice 11).
- **`bosun.signed` names the mail account.** A person's own mail account is used only when its
  name is in the grant (D30-C2), so the scope may now carry `accounts` (`--accounts`), kept for
  renewal like the rest. Without it, the sender's approval request was refused `out_of_scope`. The
  earlier signed tests had passed only because the test service's legacy mail account is open to
  everyone.
- **Renewal waits in the caller, not inside `tick`.** Golden passes `ensure_authority(wait=0)`, so
  a pending renewal returns at once and golden's own wait keeps asking the person.
- **The rehearsal** (D34-C1(9)), `--rehearse [TAG]`, runs after the hermetic run on the same
  install. It upgrades to `TAG` with `purser-admin upgrade` and then requires `check` to pass. It
  runs a second report, then snapshots, stops, restores and starts the service. A third report
  then runs, once Bosun's renewal is approved. The evidence requires that no root from before the
  restore is active again, that a fresh root was approved, and that all three emails were
  accepted. `--gateway PATH` lets the Bosun checkout drive an older installed checkout, which is
  how the VM installs `v0.59.0` and upgrades it.
- **[The upgrade guide](../../gateway/service/UPGRADING.md)** covers what to check first,
  `upgrade`, what to do when it fails, and what a restore means for the person (every grant ends;
  agents ask again; revocations carry forward).
- **RELEASES.md** gets a `v0.59.1` row (schema 13, protocol 1), so that tag can be upgraded to.

## Tests

`tests/test_bosun_golden.py` has **24 tests**.

- **The hermetic path after the install**, against a real signed-mode service with no legacy mail:
  the person's paired helper stands in for the phone, approving whatever is waiting at each pause.
  The mailbox's log shows the report reached the inbox once. The gateway shows the person holds
  every root, the only mail account is the person's own (approved on the device), and the mail
  effect was accepted with the person's approval. A second `go()` sends nothing more.
- **An unapproved scope** stops the path, and it resumes.
- **The rehearsal:** after the hermetic path, two more reports around a snapshot and restore. Bosun's
  root is ended by the fence and renewed on approval. Three emails reached the mailbox, no
  earlier root is active, and the replaced state is kept.
- **The mailbox:** it keeps and finds a message over IMAP, refuses mail before TLS and login,
  refuses a wrong IMAP password, and remembers its mailbox across a restart, with owner-only key
  and configuration files.
- **The stages before the install**, with a fake process runner:
  - preflight names every missing prerequisite with its command and runs no sudo;
  - the Tailscale name becomes the portal's origin;
  - lab mode needs no TPM or Tailscale, and says it is a rehearsal;
  - the install refuses state it didn't write, and a failed install marks nothing;
  - `--real` and `--rehearse` wait for the hermetic run.
- **The evidence and person-facing checks**, with a stand-in operator CLI: evidence that doesn't
  hold (an operator-held root, no accepted email, an empty mailbox, a mailbox holding mail only for
  someone else, a revived root, no fresh root, a missing email) stops the path. The real run revokes the sink account before importing the real
  one, passing only its path. An invitation for another gateway is refused.

Results:

- `test_bosun_golden.py`, `test_bosun_signed.py`, `test_bosun_typed_model.py`: all pass.
- Planted bugs: **20 planted, 19 caught on the first pass**, each run alone with `-x`. They cover
  the scope's `accounts`, every evidence and rehearsal-evidence check, the invitation pin, the sink
  account's revocation, refusing foreign state, the linger and TPM preflight checks, the hermetic-first
  and rehearse-after guards, the `linux-tpm` answer, and the sink's SMTP and IMAP login checks and its
  restart memory. The survivor counted every message in the mailbox, not only those to the inbox;
  a test with mail only for someone else now catches it.
- Full Bosun suite at the checkpoint (`tools/checkpoint.sh bosun`): **405 passed** in 92 s.

## On the VM (Matt's hands)

As planned on 2026-12-02 (the run itself used Ubuntu 26.04, `v0.60.x` and `gemini-3.5-flash-lite`; see below).
On a fresh Hyper-V Gen 2 VM running Ubuntu 24.04, with its virtual TPM on and Tailscale up:

1. Clone two checkouts: the gateway at `v0.59.0` (`~/purser`), and Bosun at the slice 12 tag
   (`~/purser-bosun`, `git checkout v0.59.1`).
2. `cd ~/purser-bosun/Orchestrator && python3 -m bosun.golden --gateway ~/purser/gateway --person matt
   --inbox YOUR-INBOX --model gemini-2.5-flash`. Do what each stop says, then run it again.
3. The same command with `--rehearse v0.59.1`.
4. The same command with `--real --mail-config ~/.purser/icloud.json`.

The VM results go below once they exist.

### First VM attempt (2026-12-05)

On Matt's Hyper-V VM, **Ubuntu 26.04.1** (systemd 259) with a virtual TPM, from `v0.59.0`/`v0.59.1`
tagged locally. Preflight, the mailbox, `install.sh` and matt's first passkey (fingerprint compared
and confirmed) all worked. Two bugs stopped it:

- **`bosun golden` wrote `init`'s answers through Bosun's state envelope**, which adds a `schema`
  field; `purser-admin init` refused them ("answers take only ..."). The tests had read the file back
  with `read_bundle`, which hid the field. Golden now writes plain JSON (0600), and a test checks the
  keys against the gateway's own list, asked in a separate process. It also accepts Ubuntu 26.04.
- **The `linux-tpm` Locker was locked on systemd 259**: fixed in gateway
  [step 60](../../gateway/reports/gateway-60-linux-tpm-systemd-256.md)
  ([D35-C6](../../docs/decisions.md#d35-c6)).

The VM run continues from `v0.60.0` (step 60) and `v0.60.1` (this fix), with `--rehearse v0.60.1`.

### VM results (2026-12-05)

Same VM, a fresh install from `v0.60.0` (the earlier state set aside, not deleted), Bosun at `v0.60.1`,
inbox `matt@lichbound.dev`. `libtss2-rc0t64` installed first (see step 60). The **`linux-tpm` Locker
was available** from the first start, sealed by the virtual TPM through systemd 259's user credentials.
matt's passkey was made on his iPhone in the portal over Tailscale and its fingerprint compared before
the operator's yes; every approval below was made on that phone.

- **Hermetic run: passed.** The mail account (the loopback mailbox), `bosun-hermetic` connected from
  the portal, Bosun's scope, and the report's email were each approved on the phone. Evidence: every
  root held by matt, 1 accepted mail effect, 1 message for the inbox in the mailbox's log.
- **Rehearsal (`--rehearse v0.60.1`): passed.** `purser-admin upgrade v0.60.1` (check, snapshot, stop,
  checkout, start, check; schema 13 to 13), a second report, snapshot, stop, restore, start, then a third
  report once Bosun's new root was approved. Evidence: roots from before the restore (`g-1`, `g-3`)
  revived: none; fresh root `g-31`; 3 accepted emails across the three reports.
- **Real run (`--real`): passed**, after two more fixes and a model change:
  - The real coordinator's first report reused `golden-000001`, so its workers' peer names were the
    hermetic run's and the gateway refused them (`name_taken`); nothing was sent. Each mode now names
    its reports apart (`golden-real-NNNNNN`).
  - `gemini-2.5-flash` answered HTTP 404 (retired). Matt chose `gemini-3.5-flash-lite`. golden has no
    way to change the model after setup, so the caps envelope in `service.json` was edited by hand (a
    copy kept, `check` 19 ok after a restart) and Bosun's saved scope was edited to ask for a renewal
    naming the new model, which Matt approved on the phone.
  - Evidence: every root held by matt; **4 Gemini calls through Purser, all HTTP 200** (two per
    analyst, the key held only in the Locker); the report's one email to `matt@lichbound.dev` accepted
    from Matt's iCloud account with his approval. The evidence first said "model calls: 0": it counted
    an `op` the gateway doesn't record for typed calls. It now counts this run's accepted HTTP sends to
    Gemini's origin, and the real path fails without one; rerun, it says 4.
- **Fixes from the run** are in `v0.60.2` (no gateway change). The real run used them as local edits
  on top of `v0.60.1`.

Still open from the run: golden can't change the model after setup (a renewal with a new scope is
done by hand); the mail config copied with `scp` was group-readable and Purser refused it until
`chmod 600`, which golden could check in its preflight.

## Limits

- **The tests stand in for the machine.** The tests above ran in WSL, where the install, the TPM,
  systemd, Tailscale, the portal passkey and the phone were stood in for, or skipped. The VM run
  (2026-12-05, above) is the real-machine evidence. Its follow-ups are W12 in STATUS.md.
- **The helper caches its root handles from pairing.** A person's PC/Mac helper doesn't list
  approvals under a root approved after pairing until it reloads. The test refreshes it; the
  portal lists roots fresh. This is a gateway helper issue, not fixed here.
- **`init`'s printed next step for mail has the wrong syntax**
  (`account import-mail FILE --owner P`; the CLI takes `--from FILE`). It's a gateway issue, not
  fixed here; golden uses the right form.
- **With `--gateway`, documents are added by the Bosun checkout's operator CLI** against the older
  service. The operator protocol didn't change between these tags.
