# Approving from your own device: PC, Mac or a nearby phone

To try the portal on an iPhone over Tailscale (D33, steps 47–51), follow
[portal-trial.md](portal-trial.md).

## Approving on this PC

Run the helper locally and open **http://localhost:8790** in this PC's browser.
The helper can run in WSL while Edge/Chrome on Windows supplies the passkey UI.
It can also run in Python on Windows with `cryptography` installed. The browser
offers a local passkey (for example Windows Hello) or a nearby phone. Select
**iPhone or another phone (QR)** to request the phone flow, then scan the
**browser's** QR code and authenticate on the phone. Bluetooth proximity and
browser/OS support are required for that flow; Purser does not generate its QR.

Pair this PC as its own device; don't copy the Mac's session file. From an
already paired person's page, choose **Add a device** and sign that action to
get a one-use code. Then, from `gateway/` on this PC:

```bash
python3 device/purser_person.py pair --gateway GATEWAY:PORT --code PAIRING-CODE
python3 device/purser_person.py run
```

For a person with **no enrolled device yet**, the operator can get the first
code with `purser-admin pair open matt`. Once enrolled, use the person's signed
Add a device action; the operator's replacement path is the existing 72-hour
recovery, not immediate enrollment.

Compare the certificate fingerprint at pairing. If the browser doesn't open
automatically from WSL, open the printed localhost URL manually in Windows.
Use the same localhost origin/port throughout. Enrollment offers the browser's
choice, phone, or local-device options. With an iPhone, the browser can create a
passkey saved to iCloud Keychain. Purser receives its public key, not Apple
credentials or private passkey material. The helper keeps its own distinct
session key on this PC. Existing enrollment/recovery rules apply: the operator
cannot immediately add a replacement device to an already enrolled person.

The exact request is displayed on the PC. The phone's passkey prompt verifies
you; it does not display or approve Purser's scope by itself. Approve/decline
still signs that exact request, with user verification required. Native
Windows/iPhone QR enrollment and authentication have **not been proved on this
hardware** by the WSL tests; local-provider and hybrid behavior depend on the
installed browser/OS. No live device is enrolled by these source changes.

References: [Apple's nearby-device and iCloud passkey flow](https://support.apple.com/en-euro/guide/iphone/iphf538ea8d0/27/ios/27),
[Windows cross-device authentication](https://learn.microsoft.com/en-us/windows/apps/develop/security/reference).

## Waiting-work notifications

`run` monitors effect approvals, root requests, account changes and recoveries
even when the browser is closed or displaying an approval. A new waiting set
submits one generic native notice on macOS; it contains no request text, account,
recipient, credential or gateway handle. Recovery takes priority, remains loud
in the page and terminal, and is announced again each helper run. The page's
warning banner updates separately from the exact text being signed.

Repeated polls do not repeat the same notice. A failed native submission retries
after 30 seconds; a failed/incomplete gateway check is marked stale and never
presented as an empty queue. Recovery checks do not depend on a live effect grant.
Windows/Linux use the page and terminal; native notifications in this slice are
macOS only. Keep the helper running for any of these checks to happen.

To test the Mac notification adapter without reading saved identity or connecting
to a gateway: `python3 purser_person.py notify-test`. The result is submission
status, not proof of visible delivery. macOS notification settings can suppress
it. Clicking a notice does not approve anything; open the local page and review.
Purser never changes notification settings. See [Apple's notification reference](https://developer.apple.com/library/archive/documentation/LanguagesUtilities/Conceptual/MacAutomationScriptingGuide/DisplayNotifications.html).

## Mac gateway demo

The helper also handles **person-signed root requests** (D28, step 36). In signed
mode a fresh paired device needs no effect grant to review a root request. The
same page shows its exact client identity, scope, named accounts, lifetime and
shared external-effect budget, then Touch ID signs that text. “Your grants” lists
live owner roots with a signed revoke action; their delegates lose authority too.
The helper refreshes handles from the gateway, so a first grant is usable without
pairing again. Root requests use a separate signature domain from effect approvals.
The background monitor also notices these requests without an open browser.

The person's approval key is a **passkey** held by their authenticator/provider.
On a Mac this can use Touch ID; an iCloud-synced passkey follows Apple's custody
and recovery rules. Private material never enters Purser. The gateway runs on
the Windows PC (in WSL); the Mac reaches it over pinned TLS.

| File | Runs on | What it does |
|---|---|---|
| `demo_gateway.py` | WSL | Starts the gateway (TLS, port 8742), opens a pairing window for `matt`, then has a sandboxed agent ask for approval and reports what happened |
| `forward.ps1` | Windows | Passes the Mac's connections on port 8743 through to the gateway in WSL. It only moves bytes; TLS runs end to end |
| `purser_person.py` | PC or Mac | Pairs with the gateway, monitors waiting work and serves the local approvals page |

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

An agent a person connects from the portal ("Connect an agent") gets one string instead (step 66). Run `python3 purser_agent.py connect` and paste it. That makes the agent's key, enrolls it as `~/.purser-agent/NAME.json`, asks for the access picked in the portal, and prints the line that adds Purser to Claude Code or another MCP client. If it is interrupted or a reply is lost, run it again with the same string within its 10 minutes. If an earlier agent of that name was removed in the portal, its files here are renamed, not deleted, to make room.

The same invitation as JSON still works: save it and run `python3 purser_agent.py --state NAME.json enroll --invitation invitation.json`. Such an agent starts with no operations and asks the person for its scope. `enroll` never overwrites an existing identity file.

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

## Inviting a client without effect authority

Signed mode does not allow operator root issuance. A paired person can first
request their own narrowly scoped invitation root. Write an explicit scope file,
for example `invite-scope.json` containing
`{"ops":["derive"],"budget":0,"expires_in":3600}`. These are example bounds;
service caps and the person's signature determine the actual authority.

From `gateway/` on that person's device:

```bash
python3 device/purser_person.py request-root --scope invite-scope.json --idem client-inviter-1
python3 device/purser_person.py run
```

Review and sign the exact request on the approvals page. Then repeat the same
`request-root` command to retrieve its status and public `root` ID (not a handle).
If you already have a live owner root with `derive`, use that root ID instead.

```bash
python3 device/purser_person.py invite-client --grant ROOT-ID --name claude-notes --expires-in 600 --idem invite-claude-notes-1
```

This existing `agent.invite` exchange is signed by the paired device's session.
The invitation has **no operations, documents, recipients, endpoints or accounts**.
Transfer its code and certificate fingerprint privately to the client. Enroll
with the existing agent CLI using a fresh identity path, then use MCP's
[request/status/adopt flow](../sdk/purser_mcp/README.md#request-observe-adopt).
The client's session key stays with the client; the person must sign the separate
exact scope before any useful authority is created. No operator socket is exposed
and there is no new bootstrap exception.

An identical invitation retry may return `code: null` after the first response;
codes are not stored in plaintext. Lost invitation/enrollment replies require
inspection and the existing reissue/new-invitation procedure, not overwriting a
session key or discarding unfinished task state. Full recoverable provisioning
is still X02 in the shared register. These commands neither prepare credentials
nor add documents.

## Browser support

Use Safari or Chrome. Both treat `http://localhost` as a secure page, which WebAuthn requires. The passkey must be created and used on the same page origin (`http://localhost:8790`), so don't change the port.
