# Purser gateway

The code for Purser: the broker, its wire protocol, the test harness, and the reports. It began as the experiment in [design note 58](../docs/design/58-test-plan.md), and grew phase by phase into the gateway; the status table below records each step. It's a research implementation, not production software.

All processes talk through the wire protocol in [protocol.md](protocol.md). The attack suite and the observer must never import broker code.

## Status

Current implementation, review, hardware and deployment status is in the shared
[project register](../STATUS.md). The table below is step history: each count
and "Done" label describes that step's recorded implementation/validation,
not independent review or live deployment.

| Phase | State |
|---|---|
| 0. Setup | **Done 2026-10-15.** Smoke test passes under WSL2 (kernel 6.18, Ubuntu 24.04, bubblewrap 0.9.0, unprivileged user). The unconfined control is caught |
| 1. Model | **Done 2026-10-15.** 58 tests pass, with all four vulnerable controls caught and five planted bugs caught. See [the phase 1 report](reports/phase-1.md) |
| 2. Processes | **Done 2026-10-15.** 91 tests pass. Five sandboxed hostile peers can't break out; T1, T3, and T7 hold across processes, and each control is caught. See [the phase 2 report](reports/phase-2.md) |
| 3 | Met by phase 2; the report recommends going straight to phase 4 |
| 4. Crashes and remaining tests | **Done 2026-10-15.** 121 tests pass. State persists in SQLite; the broker survives SIGKILL at six points with nothing doubled, refunded on a guess, or left unattributed. T2, T4, T8, and T9 pass; T5 and T6 partly. See [the phase 4 report](reports/phase-4.md) |
| 5. Results | **Done 2026-10-15.** See [design note 59](../docs/design/59-service-experiment-results.md) |
| 6 | Not started; now part of the agent-gateway steps in note 59 |
| Red team 1 | **Done 2026-10-15.** An outside model attacked for two rounds; no goals reached; two hardening fixes. Both rounds are now regression tests. See [the red-team report](reports/redteam-1.md) |
| Gateway 1. Mail tool | **Done 2026-10-15.** 169 tests pass. Agents send structured mail; the broker composes it, checks it, and delivers it only to authorized recipients. See [the mail tool report](reports/gateway-1-mail.md) |
| Gateway 2. Remote sessions | **Done 2026-10-15.** 200 tests pass. Remote agents sign every request with a session key; stolen handles, forged proofs, and replayed or tampered requests are refused, and both controls are caught. See [the remote sessions report](reports/gateway-2-remote.md) |
| Gateway 3. Concurrency | **Done 2026-10-15.** One thread per connection, one broker lock released while waiting. A lost-update bug from earlier phases was found and fixed. 211 tests pass. See [the concurrency report](reports/gateway-3-concurrency.md) |
| Gateway 4. Human approval | **Done 2026-10-16.** One exact effect outside a grant, approved by the delegating person: single-use, bound, expiring. 236 tests pass. See [the approval report](reports/gateway-4-approval.md) |
| Gateway 5. Tool adapters | **Done 2026-10-16.** Mail rendering runs in an untrusted, sandboxed adapter; the broker reads every part back before sending. 248 tests pass. See [the adapters report](reports/gateway-5-adapters.md) |
| Gateway 6. Approvals beyond mail | **Done 2026-10-16.** Approvals cover plain sends and writes too; the person sees the exact content; approvals never widen operations. 264 tests pass. See [the report](reports/gateway-6-approval-beyond-mail.md) |
| Gateway 7. Signed approvals | **Done 2026-10-16.** Every approval decision is signed with the person's own key over the exact effect. 275 tests pass. See [the report](reports/gateway-7-signed-approvals.md) |
| Gateway 8. Display, keys, TLS | **Done 2026-10-16.** The person signs the exact text shown; writes are shown as diffs; person keys rotate and revoke; remote sessions use pinned TLS 1.3. 290 tests pass. See [the report](reports/gateway-8-display-keys-tls.md) |
| Gateway 9. Passkey | **Done 2026-10-16.** The person's key as a passkey on their own device (Touch ID): one-time pairing over pinned TLS, WebAuthn decisions, a device helper and a Mac demo. Tested with a software passkey (319 tests pass) and with a real Touch ID on the Mac. See [the report](reports/gateway-9-passkey.md) |
| Gateway 10. Devices and recovery | **Done 2026-10-16.** People, devices, and sessions in the database; a person adds and removes devices with signed actions; recovery waits 72 hours and can be cancelled from any device (D20). 351 tests pass. See [the report](reports/gateway-10-devices-recovery.md) |
| Gateway 11. Real clock | **Done 2026-10-16.** Real elapsed time (D7): the kernel's boot-time counter within a boot, the wall clock only as an estimate; deadlines take the larger, waits only measured time; a reboot is uncertain until confirmed. 373 tests pass. See [the report](reports/gateway-11-real-clock.md) |
| Gateway 12. Invitations | **Done 2026-10-16.** A holder of `derive` invites a remote agent: a single-use, expiring code, never an existing name, no wider than the inviter; the agent enrolls over pinned TLS with its own key. Adds a command-line agent client. 398 tests pass. See [the report](reports/gateway-12-invitations.md) |
| Gateway 13. HTTP tool | **Done 2026-10-16.** Endpoints in grants (method and path, narrowing at segment boundaries); the gateway adds the stored credential and redacts it from responses; strict URLs, few agent headers, no redirects; budgets, idempotency, and uncertain outcomes as for any send. 438 tests pass. See [the report](reports/gateway-13-http-tool.md) |
| Gateway 14. status.get access | **Done 2026-10-16.** Fixes a disclosure: `status.get` answered any caller for any decision ID. It now answers only the acting lineage (or an approved effect's requester); anything else is `unknown_decision`. 449 tests pass. See [the report](reports/gateway-14-status-access.md) |
| Gateway 15. Object views | **Done 2026-10-16.** Grants can limit which objects are writable (`writes`) and pin objects to one readable version (`pins`); children inherit both and can't loosen them. 470 tests pass. See [the report](reports/gateway-15-object-views.md) |
| Gateway 16. Write IDs | **Done 2026-10-16.** `obj.write` takes an optional `idem`: a retry returns the first result, across connections and crashes; recovery now records a recovered write's version. 480 tests pass. See [the report](reports/gateway-16-write-ids.md) |
| Gateway 17. Requester pools | **Done 2026-10-16.** D23: an approved effect also counts against the requester's own pools, so separate approvals can't exceed its limit; the approver still pays. 488 tests pass. See [the report](reports/gateway-17-requester-pools.md) |
| Gateway 18. HTTP outcome | **Done 2026-10-16.** An HTTP response carries `service` (`succeeded`, `redirected`, `refused`, `failed`) beside the delivery status, and it's journaled for `status.get`. 498 tests pass. See [the report](reports/gateway-18-http-outcome.md) |
| Gateway 19. Recoverable commands | **Done 2026-10-16.** Bosun's requests 4-10: decisions in replies, `status.get` by `idem`, IDs on derive/invite/approval requests, invitation reissue, `approval.status`, `written_by` on reads, features in `hello`; fixes a 1-in-64 flake (invitation codes could start with `-`). 520 tests pass. See [the report](reports/gateway-19-recoverable-commands.md) |
| Gateway 20. Advertised features | **Done 2026-10-16.** `--advertise all\|none\|a,b,c` sets what `hello` lists without switching anything off, so Bosun's baseline profile no longer edits gateway internals. 524 tests pass |
| Gateway 21. Real mail | **Done 2026-10-16.** `--smtp-config` delivers mail through a real provider (iCloud for Matt's custom domain): STARTTLS required, certificate checked, configurable sender; honest failed/uncertain outcomes. `device/mail_config.py` and `device/mail_demo.py`. 536 tests pass. See [the report](reports/gateway-21-real-mail.md) |
| Gateway 22. Review 65's findings | **Done 2026-10-17.** A resend needs live authority (D24); connecting comes before the final check and outside the lock (new pause point `send.connected`, mail too); redaction uses the credential sent and runs before truncation; an uncertain request is settled once. 557 tests pass. See [the report](reports/gateway-22-review-65-fixes.md) |
| Gateway 23. Deadlines, durability, adapter sender | **Done 2026-10-17.** HTTP and mail each have a setup and a reply deadline, enforced by shutting the connection; `hello` reports `effect_seconds`. Versions are synced before `publish` returns. The mail adapter renders from the configured sender. 574 tests pass. See [the report](reports/gateway-23-deadlines-durability-sender.md) |
| Gateway 24. Lineage view | **Done 2026-10-17.** D25: `handle.tree` and `effects.list` let a holder see, read-only, the grants below it and every effect decided under it, with outcome and reservation; never siblings, ancestors' bounds, or handles. 587 tests pass. See [the report](reports/gateway-24-lineage-view.md) |
| Gateway 25. Mail evidence | **Done 2026-10-19.** D26: the mail server's reply is journaled as the receipt; with IMAP configured, the gateway Bccs the sending account with an unpredictable `Message-ID` and settles an uncertain send only by finding that copy and reading it back in full. Absence settles nothing; mail is never resent. 613 tests pass. See [the report](reports/gateway-25-mail-evidence.md) |
| Gateway 26. Agent SDK | **Done 2026-10-19.** D27: `sdk/purser_client`, the agent side of the protocol with typed outcomes, required stable IDs, no hidden resend, and a pinned certificate. Its second client, an expense filer, files and mails once across kills and reruns. The agent CLI and the lab's remote client moved onto it. 639 tests pass. See [the report](reports/gateway-26-sdk.md) |
| Gateway 27. Service mode | **Done 2026-10-19.** D28 phase 1: `purser.service` runs the gateway on its own (state and certificate kept, real clock, one instance per state directory, clean SIGTERM); an owner-only operator socket that refuses the lab's test-only operations; `purser-admin`; `service/install.sh` for a systemd user unit. Interim operator roots until person-signed grants. 666 tests pass. See [the report](reports/gateway-27-service.md) |
| Gateway 28. Real-API idempotency | **Done 2026-10-19.** D29: HTTP credentials carry an idempotency window (no resend after it); Idempotency-Keys are `purser-<instance>-<decision>`, unique per state database; old databases gain the new columns; the expense filer files Stripe invoice items. 683 tests pass. See [the report](reports/gateway-28-stripe-window.md) |
| Gateway 29. MCP frontend | **Done 2026-10-19.** D29: `sdk/purser_mcp`, one Purser agent as an MCP server over stdio (no new dependency): eight tools, refusals as tool results, operation IDs from content (an identical call acts once, `repeat` for a deliberate second), no handle or credential to the model. 697 tests pass. See [the report](reports/gateway-29-mcp.md) |
| Gateway 30. Operator pane | **Done 2026-10-19.** D28 phase 2: read views on the operator socket (journal from a cursor, grants with budgets, effects with receipts, approvals, agents), never a token or key; `purser-admin watch` (a live feed) and `purser-admin pane`, a read-only page on 127.0.0.1 behind a one-time login link, Host-checked, GET only, agent text as text. 713 tests pass. See [the report](reports/gateway-30-operator-pane.md) |
| Gateway 31. Settling, health, buttons | **Done 2026-10-19.** D28 phase 3: the service settles uncertain effects on a timer and checks its tools (mail server, mailbox, HTTP origins) without an effect; the views show expiry as Purser answers it; the pane gains stop-or-observe buttons (settle now, open pairing, emergency stop, revoke a session), guarded against other sites. 729 tests pass. See [the report](reports/gateway-31-settling-health-buttons.md) |
| Gateway 32. Pane token without cookies | **Done 2026-10-19.** Found in use: cookies are scoped to a host, not a port, so every localhost server got the pane's cookie. The token now travels in the link's fragment, lives in the tab's sessionStorage, and is sent as an Authorization header; no cookie is ever set or accepted. 731 tests pass. See [the report](reports/gateway-32-pane-token.md) |
| Gateway 33. Schema migrations | **Done 2026-10-19.** D30's first step: `broker.db` carries a schema version; migrations run in order, each in a transaction, with a copy saved first; newer state is refused. Tested against databases written by steps 24, 27 and 32's own code. 746 tests pass. See [the report](reports/gateway-33-migrations.md) |
| Gateway 34. Locker | **Done 2026-10-20.** D30: AES-256-GCM credential versions, TPM wrapping proved from WSL, explicit file backend for labs, locked startup without authority changes, revocation and original-version redaction. Schema 3 scrubs active plaintext and retains the pre-upgrade copy. 774 tests. See [the report](reports/gateway-34-locker.md) and [operator notes](locker/README.md) |
| Gateway 35. Accounts | **Done 2026-10-20.** 825 tests pass. D30: owner-bound named accounts, service policies and shared pools, account-bound approvals/replays, CLI administration, per-account health and a read-only Accounts pane. Optional SDK/MCP selection; legacy state preserved. See [the report](reports/gateway-35-accounts.md) |
| Gateway 36. Person-signed roots | **Done 2026-10-20.** 885 tests pass. D28 phase 4 begins: bounded requests, exact signed scope, atomic owner/client issuance, shared budgets, device grant views and signed revocation. Explicit configured cutover closes operator issuance. See [the report](reports/gateway-36-signed-roots.md) |
| Gateway 37. Owner-signed accounts | **Done 2026-10-20.** 928 tests pass. Person-account add/import/rotate/adopt/revoke requests, sealed pending credentials, exact device consent, atomic activation and immediate audited operator emergency revocation. Schema 6; historical state preserved. See [the report](reports/gateway-37-signed-accounts.md) |
| Gateway 38. Device notices and PC passkeys | **Done 2026-10-20.** 964 tests pass. Background waiting/recovery notices, a persistent warning banner, and local or nearby-phone passkey choices for PC/Mac approvals. Native macOS submission adapter; actual phone/OS UI still needs hardware verification. See [the report](reports/gateway-38-device-notices.md) |
| Gateway 67. Approvals within the person's own limits | **Done 2026-12-28.** For an agent connected the ordinary way, a one-time approval outside its grant was refused after the person signed it. It is now held to that person's own limits, and a request nobody could approve never reaches them (D19-C1). See [the report](reports/gateway-67-approve-own-limits.md) |
| Gateway 68. Agents add files | **Done 2026-12-28.** A person signs for one mapped folder and a number of new files; the agent adds them, never replacing one, and then reads and changes them (D32-C5). Long documents are read in parts through MCP. Migration 14. See [the report](reports/gateway-68-file-creation.md) |
| Gateway 66. People and agents | **Done 2026-12-23.** 1,920 tests pass (cloud run). `person add` sets a person's limits and prints the message to send them; the portal connects an agent on one page, with a first access the person picks and then signs; one string for the agent's computer; a lost enrollment reply can be asked for again; a person can remove their own agent (D36(4), (5), (7)). See [the report](reports/gateway-66-people-and-agents.md) |
| Gateway 65. Both listeners confined | **Done 2026-12-23, and run on an Ubuntu 26.04 VM.** 1,848 tests pass. The portal's web server and the agents' listener each run in a Bubblewrap sandbox with no network, gateway files or operator socket; every check stays in the gateway, which takes only named requests from one and new connections from the other. No fallback: a sandbox that can't start leaves its listener off and fails `check` (D33-C6, D33-C7). See [the report](reports/gateway-65-confined-listeners.md) |
| Gateway 64. `purser-admin setup` | **Done 2026-12-23, and run on a fresh Ubuntu 26.04 VM.** 1,757 tests pass (cloud run). One command from a fresh Ubuntu machine to a signed-in phone: system changes listed and made on one yes, three questions, the service, the phone, an optional folder and mail account, then `check`; stops and resumes anywhere; needs a TPM (D36). See [the report](reports/gateway-64-setup.md) |
| Follow-up 2026-12-23. The clock after a restart | **Done 2026-12-23.** A service had no way to go on after its machine restarted. It now does so by itself once network time agrees (D7-C2), or after `purser-admin clock confirm`, which setup also asks. See [the report](reports/followup-2026-12-23-clock.md) |
| Gateway 63. Private networks only | **Done 2026-12-23**, with step 64. The agent listener and the portal close connections from outside private networks and Tailscale before TLS; `networks` in `service.json` adds a VPN's own range (D36(8)). See [the report](reports/gateway-63-private-networks.md) |
| Gateway 62. Five review findings | **Done 2026-12-21.** 1,664 tests pass (2026-12-22, with step 61). Typed Gemini calls can't use Google's web tools or links; a mail is uploaded without the lock and checked again before its end; connections must sign in within 10 seconds, and strangers make room when the gateway is full; replies kept per connection are bounded; the MCP server can ask for typed operations, spend and read budgets. Vulnerable controls left the installed commands, and a CI workflow was added. See [the report](reports/gateway-62-review-findings.md) |
| Gateway 61. Changing an envelope | **Done 2026-12-12**; WSL checkpoint passed 2026-12-22, with step 62. `purser-admin envelope show` and `envelope change PERSON --add-endpoint/--remove-endpoint/--add-recipient/--remove-recipient` on the running service: refused when `service.json` was edited since start; saved atomically with `service.json.prev` kept, then live and journaled; `check` warns about roots outside their envelope (W12(a), D35-C7). See [the report](reports/gateway-61-envelope-change.md) |
| Gateway 60. The Linux TPM Locker on systemd 256+ | **Done 2026-12-05.** Ubuntu 26.04 (systemd 259) seals the data key as a user credential, host key and TPM together, and every credential's key type must include the TPM, since systemd there picks the key and falls back quietly; `init` checks `systemd-analyze has-tpm2` (D35-C6). Found and checked on Matt's Hyper-V VM with its virtual TPM. See [the report](reports/gateway-60-linux-tpm-systemd-256.md) |
| Gateway 59. The Linux TPM Locker | **Done 2026-11-26.** 1,594 tests pass. `"locker": "linux-tpm"` seals the data key with the machine's TPM through `systemd-creds` (TPM only, no PCRs, named), never falling back; `init` offers it where `/dev/tpmrm0` opens (D35-C5). Not yet on a real TPM. See [the report](reports/gateway-59-linux-tpm.md) |
| Gateway 58. Upgrades and releases | **Done 2026-11-26.** 1,576 tests pass. `purser-admin upgrade TAG` (fetch, refuse local changes, unannotated, unlisted or older releases, check, snapshot, stop, checkout, start, check; a failed release puts the old code back and only prints a restore), [RELEASES.md](../RELEASES.md) and its compatibility policy, the portal certificate's renewal timer (D35-C4); a lab harness hang under parallel load fixed. See [the report](reports/gateway-58-upgrade.md) |
| Gateway 57. Snapshot and restore | **Done 2026-11-26.** 1,540 tests pass. `purser-admin snapshot` (database and documents under the broker's lock, certificate, lab Locker key, hashed manifest) and `restore` (service stopped, every file checked, the replaced state kept aside): a fence ends every grant and everything waiting from before (`restored`), and revocations made since carry forward (D35-C3). See [the report](reports/gateway-57-snapshot-restore.md) |
| Gateway 56. Connect an agent | **Done 2026-11-26.** 1,511 tests pass. One signed `invite_agent` in the portal: a derive-only root ending with a 10-minute, single-use, zero-operation invitation, shown once as JSON with the agent listener's address and pin; `purser_agent.py enroll --invitation`; an Agents view; the agent asks for its scope (D35-C2). See [the report](reports/gateway-56-connect-agent.md) |
| Gateway 55. First person in the portal | **Done 2026-11-25.** 1,481 tests pass. `purser-admin person add`: a portal-only link and QR code, a first key pending until the operator confirms the fingerprint the phone shows (D35(3)); "Add a device" in the portal; a getting-started checklist; the QR encoder copied into the gateway. See [the report](reports/gateway-55-first-person.md) |
| Gateway 54. `purser-admin init` | **Done 2026-11-25.** 1,420 tests pass. A guided first configuration (D35(2)): read-only machine checks with printed fixes, explicit caps, metadata-only credential-file checks, validation by the service's own offline check on a staged copy, refusal of existing state; `install.sh` starts the service only after it. See [the report](reports/gateway-54-init.md) |
| Gateway 53. `purser-admin check` | **Done 2026-11-24.** 1,382 tests pass. A read-only first-run and pre-upgrade check, with or without a running service: settings, modes, certificates (names, key, expiry), schema, Locker, clock, signed mode, envelopes, owners, mounts, held effects, account health, portal and notices; exits 1 on a failure; never shows a secret or changes state. From MAI's recommendations, chosen by Matt. See [the report](reports/gateway-53-check.md) |
| Gateway 52. A failed notice stays due | **Done 2026-11-24.** 1,370 tests pass. Fixes I1 of the [independent review of steps 40–51](reports/review-40-51-2026-11-24.md): what a device has been told is recorded only after the push service accepts the notice, and a failed notice is retried a minute later instead of being lost; broken build `push_marks_before_delivery`. No schema or wire change. See [the report](reports/gateway-52-push-delivery.md) |
| Gateway 51. The operator beside the portal | **Done 2026-11-24.** 1,368 tests pass. D33-C4: the operator pane stays a separate localhost page over the owner-only socket, in the portal's look, with new Devices and Portal tabs (`view.devices`, `view.portal`) that never show tokens, hashes, endpoints, keys or credential IDs, and one new stop, signing people out of the portal (`portal.signout`, typed confirmation). Four new broken builds. No schema or wire version change. See [the report](reports/gateway-51-operator-beside-portal.md) |
| Gateway 50. Deciding and acting from the phone | **Done 2026-11-24.** 1,356 tests pass. D33-C3: Approve and Decline for approvals, root requests and account changes, and the person's own actions (revoke a root, device or share; cancel a recovery; confirm a device; stop everything), each a fresh passkey signature by the session's own device over the gateway's full text; new `revoke_all_roots` action revokes exactly what it lists; last-device removal warned. Three new broken builds. No schema or wire version change. See [the report](reports/gateway-50-phone-decisions.md) |
| Gateway 49. Web Push notices | **Done 2026-11-24.** 1,328 tests pass. D33-C2: subscribed devices get one of two fixed, encrypted, padded notices (RFC 8291, VAPID RFC 8292) when something waits or a recovery starts; only known push-service hosts, no redirects; at most every 2 minutes, never twice for the same items; subscriptions end with their device or a 404/410. Migration 13 (schema 13). Five new broken builds. See [the report](reports/gateway-49-push-notices.md) |
| Gateway 48. Adding a phone on the portal | **Done 2026-11-24.** 1,286 tests pass (1,278, plus the 8 QR decode tests once zbar-tools was installed). D33-C1: the helper's signed `pair` shows a QR link with the code in its fragment; the phone creates a passkey on the portal, checked before the single-use code is spent; a device added under a person's own device's window is pending until confirmed there by fingerprint (also over the wire), lapses after 10 minutes and is discarded at restart. Five new broken builds. No schema or wire version change. See [the report](reports/gateway-48-phone-enrollment.md) |
| Gateway 47. The portal: listener and read-only person view | **Done 2026-11-24.** 1,221 tests pass. D33's first step: an HTTPS listener in the service at a configured origin (TLS 1.3, certificate reread on change); sign-in with a passkey enrolled for exactly that origin; hashed in-memory sessions (15 min idle, 8 h) ended at once by device revocation; read-only views of the person's own pending items with exact text, grants without handles, accounts, documents and devices; a mobile, installable page. Nine `portal_*` broken builds. No schema or wire change. See [the report](reports/gateway-47-portal.md) |
| Gateway 46. Envelope rechecked before a reconciliation resend | **Done 2026-11-20.** 1,174 tests pass. Fixes R1 of the [self-review of steps 40–45](reports/review-40-45-claude-2026-11-20.md): an HTTP reconciliation resend now rechecks the person's envelope before connecting and before sending, and stays uncertain outside it; broken build `envelope_reconcile_unchecked`. No schema or wire change. See [the report](reports/gateway-46-reconcile-envelope.md) |
| Gateway 45. Mapped directories and GitHub operations | **Done 2026-11-13.** 1,169 tests pass. D32-C3: a mapped directory's plain files are owned documents, reached without following links; outside edits become versions; writes replace the real file atomically only while it holds the expected content, keep the prior version, and survive a crash by content hash; GitHub issue, comment and pull-request operations; `purser-admin mount`; migration 12. See [the report](reports/gateway-45-connectors.md) |
| Gateway 44. Typed HTTP operations and spend pools | **Done 2026-11-13.** 1,146 tests pass. D32-C2: Stripe invoice items and Gemini calls built by the gateway from checked fields; limits narrow on delegation; per-currency spend pools reserved at commit; signed roots grant the typed operation, never raw access to its endpoints; `op.call`, SDK `operation`, MCP `call_operation`; migration 11. See [the report](reports/gateway-44-typed-operations.md) |
| Gateway 43. Journal time, admission limits, read budgets | **Done 2026-11-13.** 1,129 tests pass. D32-C1: indexed journal not held in memory, each entry timed by elapsed clock and host UTC; limits on delegation depth, pending approvals and root requests, and connections per peer and in total; optional `max_reads` shared down the tree; migrations 9 and 10. See [the report](reports/gateway-43-hardening.md) |
| Gateway 42. Recipient/endpoint envelopes (D31(4)) | **Done 2026-11-13.** 1,105 tests pass. Per-person envelopes in `root_request_caps`; `@domain` patterns matching exactly that domain; public providers only under `public_domains`; no envelope means none (D31-C1); rechecked at admission, commit, handoff and approval; delegation narrows domains to addresses; migration 8. See [the report](reports/gateway-42-envelopes.md) |
| Gateway 41. Document owners and shares (D31) | **Done 2026-10-23.** 1,074 tests pass. Owners named at creation or by one audited `doc own`; owner-signed, revocable shares with explicit re-share permission, never wider; signed roots reach only owned/shared documents through a recorded basis rechecked at every use; migration 7. Recipient/endpoint envelope next. See [the report](reports/gateway-41-object-ownership.md) |
| Gateway 40. Review fixes (W01) | **Done 2026-10-22.** 1,037 tests pass. Effective write scope in root displays, two named accounts deny (D30-C2), health under the lock, changed startup mail files reported, fewer MCP prior-authority lookups; D28-C2 recorded; F2 per-person policy proposed. See [the report](reports/gateway-40-review-fixes.md) |
| Gateway 39. Explicit client onboarding | **Done 2026-10-21.** 1,019 tests pass. W03: SDK/MCP request/status/adopt tools, private durable task state, original-root retries and zero-operation device invitations. No gateway schema/wire change; review/hardware/live rollout remain separate. See [the report](reports/gateway-39-client-onboarding.md) |

## Accounts (D30)

For person-signed roots, the operator explicitly sets `root_request_caps` in
`service.json`; see [the exact protocol](protocol.md#person-signed-root-requests-d28-step-36).
Before configuration, status labels root authority `interim`. After cutover,
operator `root issue` and `root invite` refuse, even if caps are later removed.
Existing grants keep their expiry/revocation rules. The root CLI examples below
apply only before cutover. In signed mode, use the SDK's `request_root`, approve
on the [person's device](device/README.md), then explicitly adopt the issued handle
or invite a client through that person's signed root. No live caps are chosen here.

Credentials stay in [Locker](locker/README.md). The operator manages accounts with
`purser-admin`; the Accounts pane observes their policy, budget, status and health.
Before cutover, person-account changes remain marked interim operator work.
After cutover, add/import/rotate prepare a five-minute request for the owner's
device; the account and credential stay unchanged until it is approved. The
operator may still revoke immediately as an audited emergency stop. Service
accounts retain direct CLI management. `--idem` on staged changes makes retries
exact; reuse the ID only for the same input.

```bash
# Prompts for the credential without echo; no secret in command-line arguments.
purser-admin account add matt/api --origin https://api.example --idempotent --window 86400
purser-admin account list
purser-admin account rotate matt/api
purser-admin account adopt matt/api --idem adopt-api-1  # Owner confirms an interim account.
purser-admin account revoke matt/api

# This command is for Matt to run; Purser reads the owner-only file and keeps it.
purser-admin account import-mail --owner matt --from ~/.purser/icloud.json
```

New service accounts require an explicit policy JSON file and finite budget:

```json
{"people":["matt"],"ops":["http"],"endpoints":["POST https://api.example/v1/"]}
```

```bash
purser-admin account add service/api --origin https://api.example --policy policy.json --budget 100
purser-admin account policy service/api --policy policy.json --budget 50
```

The budget counts effects, not currency. Changing the limit preserves spent and
held amounts. Mail service policy uses `"ops":["send"]` and `"endpoints":[]`;
`account add service/mail --kind mail --config FILE --policy FILE --budget N`
reads its configuration inside Purser. New mail accounts require IMAP evidence.
Mail rotation prompts for username and password, both encrypted.

Person grants must name the account, for example `root issue --holder matt
--ops http,derive --accounts matt/api --endpoints "POST https://api.example/v1/"
--expires-in 3600 --pool report=10`. Root/agent invitations inherit account names
when omitted; `--accounts ""` narrows them away. The SDK and MCP take optional
`account="matt/api"`; omission selects one matching named account, then a unique
eligible service account. Unknown, unauthorized or ambiguous choices deny.

Legacy HTTP credentials migrate to `service/legacy-http-<origin hash>` with their
old behavior and maximum SQLite pool, as Matt approved. Existing SMTP remains
`service/legacy-mail` until matching owner import retires it (after signature in signed mode). After import, issue
new roots/invites naming the person's account, then verify before deleting the
source yourself. Imported accounts persist without it. No live service is changed
by these source changes or tests; review [both step reports](reports/gateway-35-accounts.md)
and the plaintext-backup handling before an upgrade.

## Running it (WSL2, Ubuntu 24.04)

Install the system packages once, as root, so no password is needed:

```bash
wsl -d Ubuntu-24.04 -u root -- apt-get install -y bubblewrap python3-pytest python3-cryptography
```

Run the tests from the repository's Linux path:

```bash
wsl -d Ubuntu-24.04 -- sh -c "cd /mnt/e/Concepts/Purser/gateway && python3 -m pytest -q -rf -p no:cacheprovider"
```

Sockets are created under the Linux `/tmp`, never under `/mnt/…`. The Windows filesystem mount doesn't support Unix socket files reliably.

## Layout

| Path | Contents |
|---|---|
| `protocol.md` | Wire protocol, the only interface between processes |
| `purser/wire.py` | Frame encoding |
| `purser/broker.py` | The trusted broker: handles, evaluation order, commit gate, budget pools, vulnerable switches |
| `purser/{clock,store,receiver,journal}.py` | Virtual clock (persisted), in-memory store (model tests), receiver contract, and the decision journal with its protected reserve |
| `purser/sandbox.py` | bubblewrap launcher: no network, no host filesystem, one inherited socket |
| `tests/test_sandbox_smoke.py` | Phase 0 exit check, with independent host-side evidence, plus an unconfined control that must be caught |
| `tests/test_t1_scope.py`, `test_t3_revocation.py`, `test_t7_budget.py` | Scenario tests, each run against the real broker and its vulnerable control |
| `reports/` | One short report per phase |
| `tests/probes/` | Code that runs inside the sandbox and tries to escape |
| `purser/broker_server.py` | The broker as a process: wire protocol, control channel, pause points |
| `purser/mail.py` | The mail tool's single interpretation: address grammar, composition, read-back check, and the `naive_mail` control |
| `purser/remote.py` | What a remote session signs, and the signature check |
| `harness/remote_client.py` | A remote agent over TCP: honest client and attacker |
| `purser/filestore.py` | File-backed store in the layout the observer reads |
| `adapters/` | Untrusted tool renderers, run sandboxed (`mail_render.py`) |
| `purser/webauthn.py` | Checks a passkey (WebAuthn) assertion |
| `purser/http_tool.py` | The HTTP tool: endpoints, strict URL parsing, the client, redaction |
| `device/` | The person's device helper (`purser_person.py`), a remote agent client (`purser_agent.py`), and the Mac demo; see its [README](device/README.md) |
| `harness/` | Lab, puppet, receiver process, observer, probes. Never imports broker code |
| `tests/process/` | Tests across real processes: wire, breakout, T1/T3/T7 scenarios, crashes (T8/T9), and T2/T4/T5/T6 |
| `redteam/` | Attack-script runner, compromised-agent scenario, outside rounds kept exactly as sent, and summaries for the tester |
| `tests/test_recovery.py` | Model tests for durability, recovery, reconciliation, and the journal reserve |
