# Approving from your own device: the Mac passkey demo

The helper also handles **person-signed root requests** (D28, step 36). In signed
mode a fresh paired device needs no effect grant to review a root request. The
same page shows its exact client identity, scope, named accounts, lifetime and
shared external-effect budget, then Touch ID signs that text. “Your grants” lists
live owner roots with a signed revoke action; their delegates lose authority too.
The helper refreshes handles from the gateway, so a first grant is usable without
pairing again. Root requests use a separate signature domain from effect approvals.
The page polls; macOS notifications remain a later phase-4 slice.

The person's approval key becomes a **passkey** on their Mac. Approving asks for Touch ID, and the private key never leaves the device. The gateway runs on the Windows PC (in WSL); the Mac reaches it over the local network with TLS, pinned to the gateway's certificate.

| File | Runs on | What it does |
|---|---|---|
| `demo_gateway.py` | WSL | Starts the gateway (TLS, port 8742), opens a pairing window for `matt`, then has a sandboxed agent ask for approval and reports what happened |
| `forward.ps1` | Windows | Passes the Mac's connections on port 8743 through to the gateway in WSL. It only moves bytes; TLS runs end to end |
| `purser_person.py` | Mac | Pairs with the gateway and serves the approvals page on `http://localhost:8790` |

## Steps

**1. On the PC, in WSL** (from the `gateway` folder):

```bash
python3 device/demo_gateway.py
```

It prints a certificate fingerprint and a one-time pairing code, valid for 5 minutes. The demo gateway runs on real elapsed time, so the agent's request really does lapse if it waits more than 5 minutes.

**2. On the PC, in a second window** (PowerShell, from the `gateway` folder):

```powershell
powershell -ExecutionPolicy Bypass -File device\forward.ps1
```

Windows Firewall asks once. Allow it on **Private networks** only. The script prints this PC's IP addresses.

**3. On the Mac**, copy `purser_person.py` over. The gateway requires TLS 1.3, which the Python that ships with macOS (`/usr/bin/python3`, built on LibreSSL) can't do. Use Python from python.org or Homebrew; `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"` should say OpenSSL. Then:

```bash
pip3 install cryptography
python3 purser_person.py pair --gateway <PC's IP>:8743 --code <the code> --name Matt
```

It shows the gateway's certificate fingerprint. Type `yes` only if it matches the one on the PC. A browser page opens; click **Create passkey with Touch ID**. The terminal says when it's paired.

**4. Still on the Mac:**

```bash
python3 purser_person.py run
```

The approvals page lists the agent's request. Open it, read the exact description the gateway sent, and choose **Approve with Touch ID** or **Decline**. The PC window reports what the gateway did: with an approval the mail is sent; with a decline the agent's attempt is refused. After an approval, the agent tries to reuse it for a different message and is refused.

The demo ends with a recovery: someone at the operator's console asks to add a device for `matt`. The gateway doesn't give them a code, because Matt already has a device; it starts a 72-hour wait instead. The approvals page shows a warning, and **Cancel it with Touch ID** ends it.

## A remote agent on the Mac

After pairing, the demo prints an invitation for an agent called `mac-agent`. It can read the invoice and mail the accountant, under Matt's grant, for 30 minutes. Copy `purser_agent.py` and the SDK's `purser_client` folder (from `gateway/sdk/`) side by side on the Mac, run the `enroll` command it shows, and then:

```bash
python3 purser_agent.py repl
```

Each line is an operation and its arguments as JSON. For example:

- `obj.read {"object": "obj-invoice"}`
- `handle.describe {}`
- `obj.read {"object": "obj-taxes"}`, which is refused because it's out of scope.

`python3 purser_agent.py call OP '{json}'` sends a single request. Enrolling makes the agent's own key, kept in `purser-agent.json` (owner-only). The code works once. The agent is built on the SDK (D27): a request whose reply is lost is reported, never resent, so repeat an effect yourself with the same `idem`. A `purser-agent.json` from the earlier CLI still loads.

## Managing devices

Below the approvals, the page lists your devices:

- **Add a device** (Touch ID) shows a pairing code for your next device, with the gateway's fingerprint. No operator is involved. On the new device, run `pair` with that code.
- **Remove** (Touch ID) stops a device at once: its connection closes, it can't speak for you or decide anything, and approvals it gave that haven't been used are voided.

## Real mail from your own domain (iCloud+)

Purser can deliver through a real mail server. For an iCloud+ custom domain:

1. **Create an app-specific password** at appleid.apple.com, under Sign-In and Security, App-Specific Passwords. Name it "Purser". You can revoke it there any time.
2. **In WSL, from the `gateway` folder:**
   ```bash
   python3 device/mail_config.py
   ```
   It asks for your iCloud sign-in name, the app-specific password (not shown as you type), the address to send from (your custom-domain address), and one of your own inboxes for the demo. It writes `~/.purser/icloud.json`, readable only by you. If iCloud refuses the sign-in name, run it again with just the part before the `@`.
3. **Send one real mail:**
   ```bash
   python3 device/mail_demo.py
   ```
   It shows the sender, recipient, and subject, and sends nothing until you type `send`. A sandboxed agent then sends that one message through iCloud. It also shows that a second message is over budget and that a message to anyone else is out of scope; neither reaches iCloud.

## Afterwards

- Stop the forwarder (Ctrl-C) and the demo (Enter).
- The pairing is saved in `~/.purser-person.json` on the Mac; delete it to start fresh. Each run of the demo starts a new gateway, so pair again each time.
- To remove the firewall rule: Windows Security > Firewall & network protection > Allow an app through firewall, and remove the Windows PowerShell entry it added.
- The passkey stays in the Mac's passwords list (System Settings > Passwords, or the browser's passkey settings) under `localhost`. Delete it there if you like.

## Your accounts in signed mode

An upgraded signed-mode gateway includes account requests in the approvals list.
It shows the owner, account, preparer, current settings/revision/version, proposed
settings and encrypted credential commitment. Approve or decline with Touch ID.
The credential itself never enters the browser. Review ownership adopts an
interim account without changing its credential or revocation; review revocation
prepares a stop that still needs your signature. These actions add no grants.

You can prepare your own HTTP account or rotate a credential from this helper's
terminal, using the pinned gateway session and hidden prompts:

```bash
python3 purser_person.py account add api --origin https://api.example --idem add-api-1
python3 purser_person.py account rotate api --idem rotate-api-1
python3 purser_person.py run
```

Reuse an operation ID only for an exact retry. Pending requests expire after five
minutes; new IDs prepare fresh requests. Mail import is prepared with
`purser-admin account import-mail` inside Purser, then signed here. The source
file is retained for you to retire deliberately. Import only retires a matching
legacy service mailbox after approval. Operator revocation is an immediate
emergency stop, so a stale pending rotation cannot undo it. Re-prepare and sign a
fresh rotation if you intend to resume the account.

## Browser support

Use Safari or Chrome. Both treat `http://localhost` as a secure page, which WebAuthn requires. The passkey must be created and used on the same page origin (`http://localhost:8790`), so don't change the port.
