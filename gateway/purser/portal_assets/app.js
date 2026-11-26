// The Purser portal, read-only (step 47). Every value from the gateway is put on the
// page as text (textContent), never as HTML: names, subjects and URLs can come from agents.
"use strict";

const TOKEN_KEY = "purser_portal_session";
let TOKEN = null;
try { TOKEN = sessionStorage.getItem(TOKEN_KEY); } catch {}
const state = { tab: "pending", credential: null };

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function post(path, body) {
  const headers = { "Content-Type": "application/json", "X-Purser-Portal": "1" };
  if (TOKEN) headers.Authorization = `Bearer ${TOKEN}`;
  return fetch(path, { method: "POST", credentials: "omit", cache: "no-store", headers,
                       body: JSON.stringify(body || {}) });
}

async function get(path) {
  const r = await fetch(path, { credentials: "omit", cache: "no-store",
                                headers: { Authorization: `Bearer ${TOKEN}` } });
  if (r.status === 401) { showSignIn(); throw new Error("signed out"); }
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

function ago(seconds) {
  if (seconds === null || seconds === undefined) return "";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} d`;
}

const TONE = { active: "ok", connected: "ok", pending: "warn", revoked: "bad", retired: "bad", expired: "bad", cancelled: "bad" };
const badge = (text) => h("span", { class: `badge ${TONE[text] || ""}` }, text);
const empty = (text) => h("p", { class: "empty" }, text);

// ---- sign-in ----

function showSignIn(message) {
  TOKEN = null;
  try { sessionStorage.removeItem(TOKEN_KEY); } catch {}
  document.getElementById("app").hidden = true;
  document.getElementById("signin").hidden = false;
  document.getElementById("who").textContent = "";
  document.getElementById("signin-error").textContent = message || "";
}

async function signIn() {
  const error = document.getElementById("signin-error");
  error.textContent = "";
  if (!window.PublicKeyCredential) {
    error.textContent = "This browser doesn't support passkeys.";
    return;
  }
  try {
    const begin = await (await post("/api/signin/begin")).json();
    const cred = await navigator.credentials.get({ publicKey: {
      challenge: unb64url(begin.challenge), rpId: begin.rp_id,
      userVerification: "required", timeout: 60000 } });
    const r = await post("/api/signin/finish", {
      id: begin.id, credential_id: b64url(cred.rawId),
      client_data_json: b64url(cred.response.clientDataJSON),
      authenticator_data: b64url(cred.response.authenticatorData),
      signature: b64url(cred.response.signature) });
    if (!r.ok) {
      error.textContent = "Sign-in didn't work. If you just added this device, it can't sign in until you "
        + "confirm it on a device you've already enrolled (Devices, then Confirm with passkey).";
      return;
    }
    const s = await r.json();
    TOKEN = s.token;
    try { sessionStorage.setItem(TOKEN_KEY, TOKEN); } catch {}
    start();
  } catch (e) {
    error.textContent = e && e.name === "NotAllowedError" ? "Sign-in was cancelled." : "Sign-in didn't work.";
  }
}

async function signOut() {
  await post("/api/signout").catch(() => {});
  showSignIn("Signed out.");
}

// ---- adding this device (D33-C1) ----
// The pairing code arrives in the link's fragment (#enroll=CODE), which a browser never
// sends to a server. It's kept in memory only, and the fragment is cleared at once.

let ENROLL_CODE = null;
if (location.hash.startsWith("#enroll=")) {
  ENROLL_CODE = decodeURIComponent(location.hash.slice(8));
  history.replaceState(null, "", location.pathname);
}

async function fingerprintOf(spki) {
  const hex = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", spki)),
    (b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16).toUpperCase();
  return hex.match(/.{4}/g).join(" ");
}

function showEnroll() {
  document.getElementById("app").hidden = true;
  document.getElementById("signin").hidden = true;
  document.getElementById("enroll").hidden = false;
}

async function enroll() {
  const error = document.getElementById("enroll-error");
  error.textContent = "";
  error.className = "error";
  if (!window.PublicKeyCredential) { error.textContent = "This browser doesn't support passkeys."; return; }
  const label = document.getElementById("enroll-label").value.trim().slice(0, 40);
  try {
    const begin = await (await post("/api/enroll/begin")).json();
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: unb64url(begin.challenge),
      rp: { id: begin.rp_id, name: "Purser" },
      user: { id: unb64url(begin.user_id), name: label || "Purser", displayName: label || "Purser" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      attestation: "none", timeout: 120000 } });
    const mine = await fingerprintOf(cred.response.getPublicKey());
    const r = await post("/api/enroll/finish", {
      id: begin.id, code: ENROLL_CODE || "", label,
      credential_id: b64url(cred.rawId),
      client_data_json: b64url(cred.response.clientDataJSON),
      authenticator_data: b64url(cred.response.getAuthenticatorData()) });
    const d = await r.json();
    if (!r.ok) {
      error.textContent = d.error === "code"
        ? "That code didn't work. It may have expired or been used: start again on your enrolled device."
        : "This device couldn't be added.";
      return;
    }
    ENROLL_CODE = null;
    document.getElementById("enroll-btn").hidden = true;
    document.getElementById("enroll-done").hidden = false;
    document.getElementById("enroll-fingerprint").textContent = mine;
    if (d.fingerprint !== mine) {
      error.className = "error warn";
      error.textContent = "Warning: the gateway recorded a different key than this device made. Don't confirm it.";
    }
    const byOperator = d.confirm_by === "operator";
    document.getElementById("enroll-message").textContent = d.status !== "pending"
      ? `Added for ${d.person} as ${d.device}. Its fingerprint:`
      : byOperator
        ? `One more step: your operator confirms this first device. Tell them this fingerprint, `
          + `or check it matches the one their screen shows:`
        : `One more step before this device can sign in. On a device you've already enrolled (such as your `
          + `computer's Purser page), open Devices, find ${d.device}, and check it shows this fingerprint:`;
    document.getElementById("enroll-check").textContent = d.status !== "pending" ? ""
      : byOperator ? "Once they've confirmed it, sign in here. It lapses if it isn't confirmed within 10 minutes."
      : "If it matches, choose Confirm with passkey there. Then come back here and sign in.";
    document.getElementById("enroll-signin").textContent = d.status === "pending"
      ? "It's confirmed: sign in" : "Sign in";
  } catch (e) {
    error.textContent = e && e.name === "NotAllowedError" ? "Cancelled." : "This device couldn't be added.";
  }
}

// ---- views ----

// ---- getting started (D35, step 55): shown until the first four are done ----

const START = {
  devices: (i) => i.done ? `${i.active} devices. A lost one is removed from another, with no wait.`
    : `${i.active} device${i.active === 1 ? "" : "s"}. Add a second (Devices, then Add a device): `
      + "if you lose your only one, getting back in takes a 72-hour recovery.",
  notices: (i) => i.done ? "Notices are on for this device."
    : i.available ? "Turn on notices for this device (Devices), to be told when something waits."
    : "Notices aren't available on this gateway.",
  envelope: (i) => i.done
    ? `Your agents may reach: ${[...i.recipients, ...i.endpoints].join(", ") || "nothing yet"}. Your operator sets this.`
    : "Your agents can't reach anyone yet. Ask your operator to set your envelope.",
  accounts: (i) => i.done ? "No account is waiting for you."
    : `${i.waiting} account${i.waiting === 1 ? "" : "s"} waiting for your signature (below).`,
  agent: (i) => i.done ? "An agent holds authority you signed for it (Agents)."
    : "Connect an agent (Agents, then Connect an agent). It can only ask; you sign what it gets.",
};

async function startCard() {
  const s = await get("/api/start").catch(() => null);
  if (!s || s.complete) return [];
  return [h("div", { class: "card start" }, h("h3", {}, "Getting started"),
    h("ul", { class: "checklist" }, s.items.map((i) =>
      h("li", { class: i.done ? "done" : "todo" }, (i.done ? "\u2713 " : "\u25CB ") + START[i.item](i)))))];
}

// After a restore made without the state it replaced (D35-C3(5)): removals made since the
// snapshot are unknown, so the person checks their devices.
function restoreCard() {
  const r = state.restore;
  if (!r) return [];
  return [h("div", { class: "card start" }, h("h3", {}, "Restored from a snapshot"),
    h("div", { class: "meta" }, `This gateway was restored from a snapshot of ${r.snapshot_utc}. `
      + "If you removed a device since then, remove it again (Devices). Everything you had signed "
      + "before has ended; your agents will ask again.")) ];
}

async function renderPending(el) {
  const data = await get("/api/pending");
  const items = data ? data.pending : [];
  document.getElementById("pending-count").textContent = items.length ? String(items.length) : "";
  el.replaceChildren(...restoreCard(), ...await startCard(), ...(items.length ? items.map((p) => {
    const card = h("button", { class: "card", type: "button" },
      h("h3", {}, p.op || p.kind),
      h("div", { class: "meta" }, `Asked by ${(p.requested_by || []).join(" → ")}`,
        p.expires_in !== undefined ? ` · expires in ${ago(p.expires_in)}` : ""));
    card.addEventListener("click", () => openDetail(p.approval));
    return card;
  }) : [empty("Nothing is waiting for you.")]));
}

// ---- deciding and acting (D33-C3) ----
// Every decision or action is signed by this device's passkey over the gateway's own text.
// Approve stays disabled until that text has been scrolled to its end, and the page refuses
// to sign if the text it displayed doesn't hash to what the gateway will bind.

const $ = (id) => document.getElementById(id);

async function sha256hex(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function signWith(challenge, credentialId) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: unb64url(challenge), rpId: location.hostname, userVerification: "required", timeout: 60000,
    allowCredentials: [{ type: "public-key", id: unb64url(credentialId) }] } });
  return { client_data_json: b64url(cred.response.clientDataJSON),
           authenticator_data: b64url(cred.response.authenticatorData),
           signature: b64url(cred.response.signature) };
}

function gateOnScroll(button) {
  const pre = $("detail-display");
  const check = () => {
    const seen = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 2;
    button.disabled = !seen;
    $("detail-hint").textContent = seen ? "" : "Scroll to the end of the text to approve.";
  };
  pre.onscroll = check;
  requestAnimationFrame(check);
}

function resetDialog(title, meta, text) {
  $("detail-title").textContent = title;
  $("detail-meta").textContent = meta;
  $("detail-display").textContent = text;
  $("detail-display").scrollTop = 0;
  $("detail-hint").textContent = "";
  $("detail-outcome").textContent = "";
  $("detail-outcome").className = "outcome";
  for (const id of ["detail-yes", "detail-no"]) { $(id).hidden = true; $(id).disabled = false; $(id).onclick = null; }
}

function outcome(text, bad) {
  $("detail-outcome").textContent = text;
  $("detail-outcome").className = bad ? "outcome bad" : "outcome";
  $("detail-yes").hidden = true;
  $("detail-no").hidden = true;
}

async function openDetail(id) {
  const d = await get(`/api/approval?id=${encodeURIComponent(id)}`);
  if (!d) { resetDialog("No longer waiting", "", ""); $("detail").showModal(); return; }
  resetDialog(d.op || d.kind, `Asked by ${(d.requested_by || []).join(" \u2192 ")}`
    + (d.expires_in !== undefined && d.expires_in !== null ? ` \u00b7 expires in ${ago(d.expires_in)}` : ""), d.display);
  $("detail-yes").hidden = false;
  $("detail-no").hidden = false;
  $("detail-yes").onclick = () => decide(id, true);
  $("detail-no").onclick = () => decide(id, false);
  $("detail").showModal();
  gateOnScroll($("detail-yes"));
}

async function decide(id, approve) {
  try {
    const r = await post("/api/decide/begin", { id, approve });
    const c = await r.json();
    if (!r.ok) { outcome(c.error === "not_waiting" ? "This is no longer waiting." : `Refused: ${c.error}`, true); return; }
    const shown = $("detail-display").textContent;
    if (c.display !== shown || await sha256hex(shown) !== c.display_sha256) {
      outcome("The request changed since it was shown. Close and open it again.", true);
      return;
    }
    const proof = await signWith(c.challenge, c.credential_id);
    const f = await post("/api/decide/finish", { id, approve, display_sha256: c.display_sha256, ...proof });
    const res = await f.json();
    outcome(f.ok ? `Done: ${res.status}.` : `Refused: ${res.error}`, !f.ok);
    renderPending($("pending"));
  } catch (e) {
    outcome(e && e.name === "NotAllowedError" ? "Cancelled: nothing was decided." : "Not done.", true);
  }
}

async function act(action, target, title) {
  const r = await post("/api/action/begin", { action, target: target || "" });
  const c = await r.json();
  resetDialog(title, "Signed with this device's passkey", r.ok ? c.display : "");
  $("detail").showModal();
  if (!r.ok) { outcome(`Refused: ${c.error}`, true); return; }
  const yes = $("detail-yes");
  yes.textContent = "Sign with passkey";
  yes.hidden = false;
  gateOnScroll(yes);
  yes.onclick = async () => {
    try {
      const proof = await signWith(c.challenge, c.credential_id);
      const f = await post("/api/action/finish", { nonce: c.nonce, ...proof });
      const res = await f.json();
      outcome(f.ok ? "Done." : `Refused: ${res.error}`, !f.ok);
      if (f.ok && res.qr) showPairing(res);
      if (f.ok && res.invitation) showInvitation(res.invitation);
      show(state.tab);
    } catch (e) {
      outcome(e && e.name === "NotAllowedError" ? "Cancelled: nothing was done." : "Not done.", true);
    }
  };
}

// A window for the next device (D33-C1): a phone scans the code or opens the link; the PC's
// helper takes the code. What it adds waits until you confirm it here, by its fingerprint.
function qrCanvas(rows) {
  const scale = 6, quiet = 4, n = rows.length + 2 * quiet;
  const c = h("canvas", { class: "qr", width: String(n * scale), height: String(n * scale),
    "aria-label": "QR code for adding a device" });
  const g = c.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = "#000";
  rows.forEach((row, y) => { for (let x = 0; x < row.length; x++) {
    if (row[x] === "1") g.fillRect((x + quiet) * scale, (y + quiet) * scale, scale, scale);
  } });
  return c;
}

function showPairing(res) {
  $("detail-title").textContent = "Add a device";
  $("detail-meta").textContent = `Works once, for ${ago(res.expires_in)}.`;
  $("detail-display").replaceChildren(qrCanvas(res.qr), h("p", {}, res.link),
    h("p", {}, `Or, for the helper on a computer, the code ${res.code}.`),
    h("p", {}, "The new device then waits here, under Devices, until you confirm its fingerprint."));
  $("detail-outcome").textContent = "";
}

// "Connect an agent" (step 56): the invitation is shown once, here, after the signature. The JSON
// is what `purser_agent.py enroll --invitation` and `bosun signed --invitation` read.
function showInvitation(inv) {
  $("detail-title").textContent = `Connect ${inv.peer}`;
  $("detail-meta").textContent = `Works once, for ${ago(inv.expires_in)}. Shown only now.`;
  const json = JSON.stringify({ invite: inv.invite, peer: inv.peer, code: inv.code, address: inv.address,
    gateway_port: inv.gateway_port, certificate_sha256: inv.certificate_sha256 }, null, 1);
  const copy = button("Copy invitation", async () => {
    try { await navigator.clipboard.writeText(json); copy.textContent = "Copied"; }
    catch { copy.textContent = "Copy it by hand"; }
  });
  $("detail-display").replaceChildren(
    h("p", {}, "On the agent's computer, save this as invitation.json:"), h("code", { class: "block" }, json), copy,
    h("p", {}, "Then enroll it, which makes the agent's own key there:"),
    h("code", { class: "block" }, `python3 purser_agent.py --state ${inv.peer}.json enroll --invitation invitation.json`),
    h("p", {}, "For an MCP client such as Claude Code, run the MCP server with that identity:"),
    h("code", { class: "block" }, `python3 -m purser_mcp --identity ${inv.peer}.json --task TASK`),
    h("p", {}, "The agent then asks you for what it needs. Its request waits here, under Waiting, until you sign it."),
    h("p", { class: "muted" }, "Anyone with this code in the next minutes can connect as this agent. "
      + "To cancel it, revoke its short root under Grants."));
  $("detail-outcome").textContent = "";
}

function button(label, onclick, cls) {
  const b = h("button", { class: cls ? `btn ${cls}` : "btn", type: "button" }, label);
  b.addEventListener("click", onclick);
  return b;
}

function facts(obj, skip) {
  const items = Object.entries(obj).filter(([k, v]) => !skip.includes(k) && v !== null &&
    !(Array.isArray(v) && v.length === 0));
  return h("ul", { class: "facts" }, items.map(([k, v]) =>
    h("li", {}, `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`)));
}

async function renderGrants(el) {
  const { grants } = await get("/api/grants");
  const stop = grants.length ? [h("div", { class: "card" },
    h("h3", {}, "Stop everything of mine"),
    h("div", { class: "meta" }, "Revoke every root grant you hold, and every delegate under them. Held effects stay held."),
    button("Stop everything", () => act("revoke_all_roots", "", "Stop everything"), "danger"))] : [];
  el.replaceChildren(...stop, ...(grants.length ? grants.map((g) => h("div", { class: "card" },
    h("h3", {}, g.grant), facts(g, ["grant"]),
    button("Revoke", () => act("revoke_root", g.grant, `Revoke ${g.grant}`), "danger")))
    : [empty("You hold no live root grants.")]));
}

async function renderAccounts(el) {
  const { accounts } = await get("/api/accounts");
  el.replaceChildren(...(accounts.length ? accounts.map((a) => h("div", { class: "card" },
    h("h3", {}, a.name, " ", badge(a.status || "")), facts(a, ["name", "status"])))
    : [empty("You have no accounts.")]));
}

async function renderObjects(el) {
  const o = await get("/api/objects");
  const section = (title, rows, line) => [h("h3", { class: "muted" }, title),
    ...(rows.length ? rows.map((r) => h("div", { class: "card" }, line(r))) : [empty("None.")])];
  el.replaceChildren(
    ...section("You own", o.owned, (oid) => oid),
    ...section("Shared with you", o.received, (s) => `${s.object} from ${s.grantor} (${s.level})`),
    ...section("You shared", o.granted, (s) => h("div", {}, `${s.object} with ${s.person} (${s.level})`,
      button("Revoke share", () => act("revoke_share", s.share, `Revoke share ${s.share}`), "danger"))));
}

async function renderDevices(el) {
  const { devices, recoveries } = await get("/api/devices");
  const cards = devices.map((d) => h("div", { class: "card" },
    h("h3", {}, d.device, " ", badge(d.status), d.current ? " (this one)" : ""),
    h("div", { class: "meta" }, `${d.kind}, added by ${d.added_by}`
      + (d.fingerprint ? `. Fingerprint ${d.fingerprint}` + (d.label ? `, calls itself "${d.label}"` : "") : "")),
    d.status === "pending" && d.fingerprint
      ? button("Confirm with passkey", () => act("confirm_device", d.device, `Add ${d.device}`)) : null,
    d.status === "active"
      ? button("Remove", () => act("revoke_device", d.device, `Remove ${d.device}`), "danger") : null));
  const warn = recoveries.map((r) => h("div", { class: "card" },
    h("h3", {}, `Recovery ${r.recovery} is waiting`),
    h("div", { class: "meta" }, `Someone asked the operator to add a device for you. Ready in ${ago(r.ready_in)}. If it wasn't you, cancel it.`),
    button("Cancel it", () => act("cancel_recovery", r.recovery, `Cancel ${r.recovery}`), "danger")));
  const add = h("div", { class: "card" }, h("h3", {}, "Add a device"),
    h("div", { class: "meta" }, "A phone, tablet or computer. You confirm it here before it can do anything."),
    button("Add a device", () => act("pair", "", "Add a device")));
  el.replaceChildren(await pushPanel(), ...warn, ...cards, add);
}

// ---- agents (step 56): who connected through you, and what you signed for them ----

async function renderAgents(el) {
  const { invitations, grants } = await get("/api/agents");
  const name = h("input", { id: "agent-name", maxlength: "64", autocomplete: "off", placeholder: "laptop-claude",
    pattern: "[A-Za-z0-9_-]{1,64}" });
  const connect = h("div", { class: "card" }, h("h3", {}, "Connect an agent"),
    h("div", { class: "meta" }, "Gives a new agent a one-time code to connect with. It gets no authority: "
      + "it asks you, and you sign each request."),
    h("label", { class: "field" }, "Agent's name (letters, digits, - and _) ", name),
    button("Connect an agent", () => {
      const n = name.value.trim();
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(n)) { name.focus(); return; }
      act("invite_agent", n, `Connect ${n}`);
    }));
  const held = grants.map((g) => h("div", { class: "card" },
    h("h3", {}, g.agent, " ", badge("active")),
    h("div", { class: "meta" }, `${g.root}: ${g.ops.join(", ") || "no operations"}, ends in ${ago(g.expires_in)}`),
    button("Revoke", () => act("revoke_root", g.root, `Revoke ${g.root}`), "danger")));
  const invited = invitations.slice().reverse().map((i) => h("div", { class: "card" },
    h("h3", {}, i.agent, " ", badge(i.status === "redeemed" ? "connected" : i.status)),
    h("div", { class: "meta" }, i.status === "pending" ? `Invitation ${i.invite}, open for ${ago(i.expires_in)}`
      : `Invitation ${i.invite}`)));
  el.replaceChildren(connect,
    h("h3", { class: "muted" }, "Authority your agents hold"),
    ...(held.length ? held : [empty("None yet.")]),
    h("h3", { class: "muted" }, "Invitations"),
    ...(invited.length ? invited : [empty("None yet.")]));
}

// ---- notices on this device (D33-C2) ----

async function pushPanel() {
  const box = h("div", { class: "card" }, h("h3", {}, "Notices on this device"));
  const status = h("p", { class: "meta" });
  box.append(status);
  const info = await get("/api/push").catch(() => null);
  const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  if (!info || !info.available) { status.textContent = "Notices aren't available on this gateway."; return box; }
  if (!supported) {
    status.textContent = "This browser can't receive notices here. On an iPhone, add Purser to your Home Screen "
      + "(Share, then Add to Home Screen), open it from there, and try again.";
    return box;
  }
  status.textContent = info.subscribed
    ? "On. You'll be told when something is waiting, never what it is."
    : "Off. Turn on to be told when something is waiting.";
  const button = h("button", { class: "btn", type: "button" }, info.subscribed ? "Turn off" : "Turn on");
  button.addEventListener("click", async () => {
    try {
      const reg = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
      if (info.subscribed) {
        const existing = await reg.pushManager.getSubscription();
        if (existing) await existing.unsubscribe();
        await post("/api/push/unsubscribe");
      } else {
        if (await Notification.requestPermission() !== "granted") { status.textContent = "Notices weren't allowed."; return; }
        const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64url(info.key) });
        const keys = sub.toJSON().keys || {};
        const r = await post("/api/push/subscribe", { endpoint: sub.endpoint, p256dh: keys.p256dh, auth: keys.auth });
        if (!r.ok) { await sub.unsubscribe(); status.textContent = "The gateway didn't accept this device's push service."; return; }
      }
      show("devices");
    } catch { status.textContent = "That didn't work."; }
  });
  box.append(button);
  return box;
}

const RENDER = { pending: renderPending, grants: renderGrants, accounts: renderAccounts,
                 objects: renderObjects, agents: renderAgents, devices: renderDevices };

async function show(tab) {
  state.tab = tab;
  for (const b of document.querySelectorAll(".tabs button")) {
    b.setAttribute("aria-selected", String(b.dataset.tab === tab));
  }
  for (const name of Object.keys(RENDER)) document.getElementById(name).hidden = name !== tab;
  try { await RENDER[tab](document.getElementById(tab)); } catch {}
}

async function start() {
  const me = await get("/api/me").catch(() => null);
  if (!me) return;
  document.getElementById("signin").hidden = true;
  document.getElementById("app").hidden = false;
  document.getElementById("who").textContent = me.person;
  state.restore = me.restore || null;
  show(state.tab);
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("signin-btn").addEventListener("click", signIn);
  document.getElementById("signout").addEventListener("click", signOut);
  document.getElementById("detail-close").addEventListener("click", () => {
    document.getElementById("detail").close();
    document.getElementById("detail-yes").textContent = "Approve";
  });
  for (const b of document.querySelectorAll(".tabs button")) b.addEventListener("click", () => show(b.dataset.tab));
  document.addEventListener("visibilitychange", () => { if (!document.hidden && TOKEN) show(state.tab); });
  // A notice arriving while the portal is open refreshes what's shown (the worker says only that one came).
  const refresh = () => { if (!document.hidden && TOKEN && !document.getElementById("detail").open) show(state.tab); };
  if ("serviceWorker" in navigator) navigator.serviceWorker.addEventListener("message", (e) => {
    if (e.data && e.data.purser === "notice") refresh();
  });
  setInterval(refresh, 30000);
  document.getElementById("enroll-btn").addEventListener("click", enroll);
  document.getElementById("enroll-signin").addEventListener("click", () => {
    document.getElementById("enroll").hidden = true;
    showSignIn();
    signIn();
  });
  if (ENROLL_CODE) showEnroll(); else if (TOKEN) start(); else showSignIn();
});
