# Gateway step 54: `purser-admin init`

2026-11-25. The first deployment step of [D35](../../docs/decisions.md#d35), D35(2): a guided first
configuration for a new service. No schema, wire or operator-socket change: `init` is a command-line
tool that writes `service.json` and nothing else. The live service, its state and Matt's private
files were not touched; every test used a temporary state directory and fake system tools.

## What it does

`purser-admin init [--answers FILE] [--json]` takes a fresh checkout to a gateway that starts in
signed mode.

1. **Looks at the machine, read-only.** Each finding is ok, warn or fail, with the command that
   fixes it:
   - Python (3.10 or later) and `cryptography` (41 or later);
   - bubblewrap, by actually confining `/usr/bin/true` with the service's own sandbox arguments;
   - systemd running, and linger on (`loginctl show-user`);
   - the Locker: on WSL, Purser's Windows TPM helper and `cmd.exe`; on plain Linux, whether
     `/dev/tpmrm0` exists and this user can open it, with `usermod -aG tss` as the fix. There
     is no Linux TPM backend yet (step 59, [D35-C1](../../docs/decisions.md#d35-c1)), so only
     the lab file backend is offered there;
   - Tailscale (`tailscale status --json`), for the portal's suggested name;
   - whether the agent and portal ports are free.

   The only commands it runs are `loginctl show-user` and `tailscale status --json`. Anything
   else is refused before it starts. Fixes are **printed for the operator to run**, never run.
2. **Asks, or reads the answers file:** the Locker backend; whether agents on other machines
   connect (`remote_host` 0.0.0.0 or 127.0.0.1) and on which port; the root request caps; the
   first person's name and envelope (addresses, `@domain` patterns, endpoints); the portal; and
   an optional mail configuration file to import after the first start.
   - **Caps are never invented.** The service's rule (`root_requests.limits`) stands: `init`
     shows suggested values (derive, read, write, send; 7 days; 50 sends), the operator accepts
     or changes each, and an answers file must spell them out.
   - **Portal:** Tailscale (origin `https://NAME:8755` from `tailscale status`, certificate paths
     under `~/.purser/tls`; if the certificate isn't there yet, it prints the `tailscale cert`
     commands and stops), a **lab** portal (a self-signed certificate for a `.test` name, made in
     the state directory and labelled as lab use), or none.
   - **The mail file is never opened.** `init` checks that it exists, is a regular file, is the
     operator's and is mode 0600, and prints the `account import-mail` command for after the
     first start.
3. **Validates with the service's own code.** It writes the candidate to a staged copy inside the
   state directory and runs the offline `check` on it (which calls `load_settings`). Any failure,
   such as a portal origin the service would refuse or a certificate that can't be read, stops
   `init` and nothing is written.
4. **Writes `service.json`,** mode 0600 in a 0700 state directory, whatever the umask. It links
   the file into place, so it never replaces one that appeared meanwhile.
5. **Prints what's next:** start the service, `pair open PERSON` and pair the first device (until
   step 55 puts this in the portal), the mail import if one was named, and `check`.

It **refuses a state directory that already has `service.json` or a database**. An existing
service is upgraded (D35(6), step 58), never re-initialized. Asked interactively, it refuses before
the first question.

**`install.sh`** now runs `init` when there's no `service.json`, and enables and starts the
service only after it succeeds, so the first start is already in signed mode. With
`PURSER_INIT_ANSWERS=FILE` it runs `init --answers FILE`, for a scripted install such as the VM
golden path (D35(7)). Without a terminal or answers it prints the two commands and stops.

The answers file and `--json` result are described in [protocol.md](../protocol.md#purser-admin-init).

## Vulnerable controls

`purser.init.VULNERABILITIES`, given to `init --vulns` in tests only:

| Switch | Turns off | The test that sees it |
|---|---|---|
| `init_overwrites_state` | refusing an existing `service.json` or database | an existing config is replaced |
| `init_loose_modes` | 0700/0600 whatever the umask | under umask 0 the modes are open |
| `init_runs_fix_commands` | printing fixes instead of running them | the fake `sudo` logs `loginctl enable-linger` |
| `init_reads_secret_files` | metadata-only checks of the mail file | a Python audit hook sees the file opened |
| `init_skips_validation` | writing only what the service accepts | a refused portal origin is written |

## Result

- **22 model tests** in `tests/test_init.py` (answers, prerequisites and their fixes, the
  read-only command list, the interview, credential-file metadata, the lab certificate, a port in
  use, a file owned by someone else, and never replacing a config that appears meanwhile).
- **16 process tests** in `tests/process/test_init_service.py`, each running `purser-admin init`
  as a separate process with fake system tools first on `PATH`:
  - answers to a written config; the **real service starts from it in signed mode**, with a lab
    portal listening, and `purser-admin check` passes;
  - the questions, answered on stdin, write what the answers file would;
  - a TPM Locker on plain Linux is refused;
  - existing `service.json` or database refused and left byte-for-byte unchanged (and replaced
    on `init_overwrites_state`);
  - only the two read-only commands run; fixes are printed (and run on `init_runs_fix_commands`);
  - the mail configuration is never opened, seen by an audit hook, and its content never appears
    (opened on `init_reads_secret_files`); a mail file others can read stops `init`;
  - a config the service would refuse writes nothing (written on `init_skips_validation`);
  - a missing Tailscale certificate prints the `tailscale cert` commands without running them;
  - modes stay private under umask 0 (open on `init_loose_modes`);
  - a port in use stops `init`.
- Full gateway suite: **1420 passed** in 821.51 s (1,382 before, plus 38).
- Process suite, **three consecutive times**: **378 passed** (417.55 s, 455.13 s, 479.47 s).
- **16 of 16 planted bugs caught** after a clean baseline, each restored byte for byte. Three
  survived the first pass and now have tests: linking replaced by replacing (a config that appears
  between the refusal and the write), a busy port counted as free, and the owner check on the mail
  file.

## Limits

- **Not yet run on a fresh machine.** That's the VM golden path (slice 12). The tests run on
  WSL, where the real `bwrap`, Python and `cryptography` are checked; systemd, linger and
  Tailscale were faked.
- **The first device is still paired with the helper.** Step 55 adds the portal's one-time
  code.
- **The interactive mode doesn't edit an answer.** A mistake means Ctrl-C and starting over;
  nothing has been written until the end.
- **No `--reconfigure`.** Changing an existing service's settings is still by hand, then `check`.
