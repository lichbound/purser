// The Purser portal, read-only (step 47). Every value from the gateway is put on the
// page as text (textContent), never as HTML: names, subjects and URLs can come from agents.
"use strict";

const TOKEN_KEY = "purser_portal_session";
let TOKEN = null;
try { TOKEN = sessionStorage.getItem(TOKEN_KEY); } catch {}
const state = { tab: "pending" };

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

const TONE = { active: "ok", pending: "warn", revoked: "bad", retired: "bad", expired: "bad" };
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
    if (!r.ok) { error.textContent = "Sign-in didn't work. Use a passkey enrolled for this portal."; return; }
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
    document.getElementById("enroll-message").textContent = d.status === "pending"
      ? `Added for ${d.person}, waiting for you. On a device you've already enrolled, confirm ${d.device} only if it shows this fingerprint:`
      : `Added for ${d.person} as ${d.device}. Its fingerprint:`;
    document.getElementById("enroll-check").textContent = d.status === "pending"
      ? "Then sign in here." : "";
  } catch (e) {
    error.textContent = e && e.name === "NotAllowedError" ? "Cancelled." : "This device couldn't be added.";
  }
}

// ---- views ----

async function renderPending(el) {
  const data = await get("/api/pending");
  const items = data ? data.pending : [];
  document.getElementById("pending-count").textContent = items.length ? String(items.length) : "";
  el.replaceChildren(...(items.length ? items.map((p) => {
    const card = h("button", { class: "card", type: "button" },
      h("h3", {}, p.op || p.kind),
      h("div", { class: "meta" }, `Asked by ${(p.requested_by || []).join(" → ")}`,
        p.expires_in !== undefined ? ` · expires in ${ago(p.expires_in)}` : ""));
    card.addEventListener("click", () => openDetail(p.approval));
    return card;
  }) : [empty("Nothing is waiting for you.")]));
}

async function openDetail(id) {
  const d = await get(`/api/approval?id=${encodeURIComponent(id)}`);
  const dialog = document.getElementById("detail");
  if (!d) {
    document.getElementById("detail-title").textContent = "No longer waiting";
    document.getElementById("detail-meta").textContent = "";
    document.getElementById("detail-display").textContent = "";
  } else {
    document.getElementById("detail-title").textContent = d.op || d.kind;
    document.getElementById("detail-meta").textContent =
      `Asked by ${(d.requested_by || []).join(" → ")} · ${d.status || "pending"}`;
    document.getElementById("detail-display").textContent = d.display;
  }
  dialog.showModal();
}

function facts(obj, skip) {
  const items = Object.entries(obj).filter(([k, v]) => !skip.includes(k) && v !== null &&
    !(Array.isArray(v) && v.length === 0));
  return h("ul", { class: "facts" }, items.map(([k, v]) =>
    h("li", {}, `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`)));
}

async function renderGrants(el) {
  const { grants } = await get("/api/grants");
  el.replaceChildren(...(grants.length ? grants.map((g) => h("div", { class: "card" },
    h("h3", {}, g.grant), facts(g, ["grant"]))) : [empty("You hold no live root grants.")]));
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
    ...section("You shared", o.granted, (s) => `${s.object} with ${s.person} (${s.level})`));
}

async function renderDevices(el) {
  const { devices, recoveries } = await get("/api/devices");
  const cards = devices.map((d) => h("div", { class: "card" },
    h("h3", {}, d.device, " ", badge(d.status), d.current ? " (this one)" : ""),
    h("div", { class: "meta" }, `${d.kind}, added by ${d.added_by}`)));
  const warn = recoveries.map((r) => h("div", { class: "card" },
    h("h3", {}, `Recovery ${r.recovery} is waiting`),
    h("div", { class: "meta" }, `Someone asked the operator to add a device for you. Ready in ${ago(r.ready_in)}. Cancel it from your device helper if it wasn't you.`)));
  el.replaceChildren(await pushPanel(), ...warn, ...cards);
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
                 objects: renderObjects, devices: renderDevices };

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
  show(state.tab);
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("signin-btn").addEventListener("click", signIn);
  document.getElementById("signout").addEventListener("click", signOut);
  document.getElementById("detail-close").addEventListener("click", () => document.getElementById("detail").close());
  for (const b of document.querySelectorAll(".tabs button")) b.addEventListener("click", () => show(b.dataset.tab));
  document.addEventListener("visibilitychange", () => { if (!document.hidden && TOKEN) show(state.tab); });
  document.getElementById("enroll-btn").addEventListener("click", enroll);
  document.getElementById("enroll-signin").addEventListener("click", () => {
    document.getElementById("enroll").hidden = true;
    showSignIn();
    signIn();
  });
  if (ENROLL_CODE) showEnroll(); else if (TOKEN) start(); else showSignIn();
});
