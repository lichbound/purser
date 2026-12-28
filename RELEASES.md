# Releases

Each release is an annotated git tag, `vMAJOR.MINOR.PATCH`; the minor number follows the gateway step
([D35-C4](docs/decisions.md#d35-c4)). `purser-admin upgrade TAG` reads this table **at the tag it is
about to install**, so a tag must list itself here. Matt creates and pushes the tags.

The storage schema is the state database's `user_version`; the wire protocol is what `hello` reports.
They are separate numbers: no client should infer one from the other.

| Tag | Storage schema | Wire protocol | What it adds |
|---|---|---|---|
| v0.58.0 | 13 | 1 | The first tagged release: deployment through step 58 (`init`, first person in the portal, connect an agent, snapshot and restore, `upgrade`, the certificate timer) |
| v0.59.0 | 13 | 1 | The `linux-tpm` Locker on plain Linux, through `systemd-creds` (step 59) |
| v0.59.1 | 13 | 1 | No gateway change: Bosun's typed Gemini (slice 11) and `bosun golden` (slice 12), the [upgrade guide](gateway/service/UPGRADING.md), and a test-only launcher in `gateway/testsupport/` |
| v0.60.0 | 13 | 1 | The `linux-tpm` Locker on systemd 256 and later (Ubuntu 26.04): a user credential, host key and TPM together, its key type checked; `init` checks `systemd-analyze has-tpm2` (step 60, D35-C6) |
| v0.60.1 | 13 | 1 | No gateway change: `bosun golden` writes `init`'s answers as plain JSON, and accepts Ubuntu 26.04 |
| v0.60.2 | 13 | 1 | No gateway change: `bosun golden` names each mode's reports apart, and its real evidence counts this run's Gemini calls and requires one |
| v0.62.0 | 13 | 1 | `purser-admin envelope show` and `change` on a running service (step 61), and Bosun's `model` command (slice 13). Five review findings (step 62): Gemini calls without Google's web tools or links, mail uploaded without the lock, a sign-in deadline (`limits.sign_in_seconds`) with room made for agents, bounded replies, typed operations through MCP; no installed command takes a vulnerable control. Small fixes after the VM run: `init` prints an `import-mail` command that works, the device helper lists work under newly approved roots, and `bosun golden` checks the mail configuration's mode before its real run |
| v0.64.0 | 13 | 1 | One-command setup: `gateway/service/setup.sh` and `purser-admin setup` (step 64), and private networks only for agents and the portal, with `networks` in `service.json` for a VPN that uses other addresses (step 63). **Before upgrading:** anything that reaches the gateway from a public address stops working until its network is listed. After the machine restarts, grants and approvals go on once its time agrees with network time, or after `purser-admin clock confirm`; before this release a service stayed paused. A failed `git fetch` during `upgrade` says why |
| v0.65.0 | 13 | 1 | The portal's web server and the agents' listener each run in a sandbox of their own, so a flaw in TLS or HTTP parsing isn't one in the gateway (step 65). Nothing changes for agents, phones or `service.json`. **Before upgrading:** Bubblewrap must be able to start a sandbox under the service, as `init` and `setup` check; otherwise that listener stays off, `check` fails and `upgrade` puts the old release back |
| v0.66.0 | 13 | 1 | People and agents, the simple way (step 66). `purser-admin person add NAME` asks whom that person's agents may email, makes their link and prints the message to send them. The portal's Connect an agent is one page: pick the agent's first access, sign, paste one string into `purser_agent.py connect` on its computer, and sign the request it then makes. A person can remove their own agent. An agent whose enrollment reply was lost can ask again with the same key. `purser-admin snapshot` makes its folder on a new install. Nothing changes for agents already connected |
| v0.67.0 | 13 | 1 | One-time approvals reach past the agent's grant (step 67). A person can approve one exact email, message, web request or document change outside the grant they signed, if it's within their own limits; until now signing it was refused. A request nobody could approve is refused at once instead of waiting. The MCP server's instructions say when to ask for an approval and when for access |
| v0.68.0 | 14 | 1 | Agents can add files (step 68). A person signs for one mapped folder and how many files; the agent then adds them with `create_document`, and reads and changes what it added. Nothing is ever replaced, renamed or deleted. The portal's Connect page offers it. The MCP server reads a long document in parts instead of cutting it off at 20,000 characters |

## Compatibility (closes X07)

- **Wire protocol 1 holds throughout `v0.x`.** New abilities are negotiated features in `hello`,
  never a changed meaning for an existing frame.
- **Upgrades go forward only.** `upgrade` refuses a release whose schema is older than the database's.
- **A database newer than the code refuses to start**, naming both schemas.
- **Rollback is a restore** of the snapshot `upgrade` took, through the fence (D35-C3): every grant
  from before ends, and agents ask again. When a failed upgrade didn't change the schema, `upgrade`
  puts the previous code back by itself and nothing else changes.
- Migrations only add, and each start that migrates keeps a copy of the database it started from
  (`broker.db.vN-TIME.bak`).
