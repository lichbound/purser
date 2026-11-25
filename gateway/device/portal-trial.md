# Trying the portal on a real iPhone (W10)

A step-by-step trial of D33 (steps 47–51) on real hardware: a **disposable** Purser service in
WSL with a portal on your tailnet, your PC as the first enrolled device, and your iPhone added
by QR code, receiving a notice through Apple, and approving with Face ID.

It never touches the live service (`~/.purser/service`) or your real credentials. Everything
lives in `~/.purser/trial` and is deleted at the end. **You run every command yourself:** the
Tailscale, network and certificate steps change your system.

About an hour the first time. Write down what happens at each ✅. Those notes are the W10
evidence.

## What you need

- The PC, with WSL2 Ubuntu 24.04 and systemd enabled (as for the service, D28). Windows Hello
  (PIN, face or fingerprint) set up.
- An iPhone on iOS 16.4 or later, with Face ID or Touch ID, and iCloud Keychain on.
- A Tailscale account. The free plan is enough.

## 1. Tailscale inside WSL

Install Tailscale **inside WSL**, so the portal gets its own name on your tailnet and nothing has
to be forwarded from Windows. Tailscale's own script installs it. Read it before running it if
you like: https://tailscale.com/install.sh

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up --hostname purser-trial
tailscale status
```

Sign in at the link it prints.

In the Tailscale admin console:

1. Open **DNS**.
2. Make sure **MagicDNS** is on.
3. Under **HTTPS Certificates**, choose **Enable HTTPS**.

> ⚠️ Certificate names are public. Tailscale gets its certificates from Let's Encrypt, so
> `purser-trial.<your-tailnet>.ts.net` will appear in public Certificate Transparency logs. The
> name becomes public; the machine stays reachable only from your tailnet.

Find your full name: it's `purser-trial.<tailnet>.ts.net`, shown by
`tailscale status --json | grep DNSName`. Below, `NAME` stands for that full name.

## 2. The certificate

```bash
mkdir -p ~/.purser/trial/portal && chmod 700 ~/.purser ~/.purser/trial
sudo tailscale cert --cert-file ~/.purser/trial/portal/cert.pem --key-file ~/.purser/trial/portal/key.pem NAME
sudo chown "$USER": ~/.purser/trial/portal/*.pem && chmod 600 ~/.purser/trial/portal/key.pem
```

The certificate lasts about 90 days. Rerunning the same command renews it, and the portal picks
up the new files without a restart.

## 3. The iPhone on the tailnet

1. Install **Tailscale** from the App Store.
2. Sign in to the same tailnet and turn the VPN on.
3. Open Safari at `https://NAME:8755/`. It won't load yet, but it shouldn't warn about the
   certificate once the service is running.

## 4. A disposable service with a portal

Write `~/.purser/trial/service.json`, replacing `NAME`:

```json
{
  "locker": "file",
  "remote_host": "127.0.0.1",
  "remote_port": 8763,
  "settle_seconds": 0,
  "health_seconds": 0,
  "root_request_caps": {
    "ops": ["read", "send", "http", "derive"], "max_seconds": 3600,
    "budgets": {"send": 1, "http": 1},
    "envelopes": {"matt": {"recipients": [], "endpoints": []}}
  },
  "portal": {
    "origin": "https://NAME:8755",
    "cert": "~/.purser/trial/portal/cert.pem",
    "key": "~/.purser/trial/portal/key.pem",
    "listen": "0.0.0.0",
    "port": 8755
  }
}
```

- `remote_host` 127.0.0.1 keeps the agent port off the network; only the portal is on the tailnet.
- Port 8763 avoids the live service's 8753.
- The root-request caps switch on signed mode, which owner-signed account changes need.

Start it in its own WSL terminal, from the repository's `gateway` folder:

```bash
chmod 600 ~/.purser/trial/service.json
python3 -m purser.service --state ~/.purser/trial
```

✅ The output includes `purser service: portal https://NAME:8755 on port 8755`. On the iPhone,
Safari now shows the Purser sign-in page with no certificate warning.

## 5. Your PC as the first device (Windows Hello)

The helper keeps its pairing in `~/.purser-person.json`, one per user, and pairing overwrites it.
If this WSL user already has a helper paired with the live service, move it aside first:

```bash
[ -f ~/.purser-person.json ] && mv ~/.purser-person.json ~/.purser-person.json.live
```

In a second WSL terminal, from `gateway/`:

```bash
python3 -m purser.admin --state ~/.purser/trial pair open matt
python3 device/purser_person.py pair --gateway 127.0.0.1:8763 --code THE-CODE
```

1. Compare the certificate fingerprint the helper shows with the one `pair open` printed.
2. In Edge on Windows, at the page it opens (`http://localhost:8790`), create the passkey with
   **This device** (Windows Hello).
3. Then run:

   ```bash
   python3 device/purser_person.py run
   ```

✅ The helper page shows Matt's devices. If Windows Hello fails here, pair the Mac instead, as in
[README.md](README.md). That is also a W02 finding.

## 6. Add the iPhone by QR code (step 48)

1. On the PC's helper page: **Your devices → Add a device → Confirm with passkey** (Windows Hello).
   ✅ A QR code appears, with a link `https://NAME:8755/#enroll=…` under it.
2. On the iPhone: point the **Camera** at the QR code and open the link in Safari.
   ✅ "Add this device" appears.
3. Type a name (for example "Matt's iPhone") and tap **Create a passkey**. Allow Face ID and save
   to iCloud Keychain.
   ✅ The phone asks you to confirm it on an enrolled device and shows a fingerprint like
   `4F2A 9C1E 77B0 D3A5`. **It can't sign in until you confirm it there.**
4. On the PC's helper page, the new device shows as pending with a fingerprint.
   ✅ **The two fingerprints match exactly.** Then **Confirm with passkey** (Windows Hello).
5. On the iPhone, tap **Sign in**, then Face ID.
   ✅ You're signed in as matt, with the Waiting, Grants, Accounts, Documents and Devices tabs.

Try also: a second scan of the same QR code is refused ("That code didn't work").

## 7. Notices (step 49)

1. In Safari: **Share → Add to Home Screen**, then open **Purser** from the Home Screen. Notices
   only work from there.
2. Sign in again (Face ID). Open **Devices → Notices on this device → Turn on** and allow
   notifications.
   ✅ It says "On".
3. In WSL, stage a change that waits for Matt. It asks for a credential: type anything, such as
   `Bearer trial-not-real`.

   ```bash
   python3 -m purser.admin --state ~/.purser/trial account add matt/trial-api --origin https://example.com --idem trial-1
   ```

   ✅ Within a few seconds the iPhone shows **"Purser: Something is waiting for you."**, even
   locked. Note how long it took. The notice must say nothing about what it is.

## 8. Approve on the iPhone (step 50)

1. Tap the notice. The portal opens on **Waiting**.
2. Open the request and scroll to the end of the text. **Approve** is greyed out until you do.
3. Tap **Approve**, then Face ID.
   ✅ "Done: approved."
4. In WSL:

   ```bash
   python3 -m purser.admin --state ~/.purser/trial account list
   ```

   ✅ `matt/trial-api` is listed.

Try also:
- Stage another change (`--idem trial-2`) and **Decline** it.
- On **Grants**, if any root exists: **Revoke**.
- On **Devices**: remove the PC from the phone, or the phone from the PC. A removed phone is
  signed out.

## 9. The operator's side (step 51)

```bash
python3 -m purser.admin --state ~/.purser/trial pane
```

Open the printed `http://localhost:…/#token=…` link in a Windows browser.

1. ✅ **Portal** lists the iPhone's session and its notice subscription (host `web.push.apple.com`).
2. ✅ **Devices** lists both devices.
3. Use **Sign everyone out**, typing `sign out`. ✅ The phone's next tap goes back to sign-in.

## 10. Clean up

1. Stop the service (Ctrl-C) and the helper.
2. Delete the trial state, and put back any live helper pairing you moved aside in step 5:

   ```bash
   rm -rf ~/.purser/trial ~/.purser-person.json
   [ -f ~/.purser-person.json.live ] && mv ~/.purser-person.json.live ~/.purser-person.json
   ```

3. Remove the trial passkeys:
   - On the iPhone: **Settings → Passwords**, search for `NAME`, then delete.
   - On Windows: **Settings → Accounts → Passkeys**, then delete the `localhost` one from this trial.
4. Remove the Home Screen icon.
5. If you don't want the WSL node on your tailnet: `sudo tailscale logout`.

## What to send back

Send a few lines for each ✅. Include:
- the iOS version and Safari's behavior at each step;
- whether Windows Hello worked at step 5;
- how long the notice took;
- anything that read wrongly or surprised you.

These close the W10 hardware row in STATUS.md. Failures are useful too.
