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
  el.replaceChildren(...warn, ...cards);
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
  if (TOKEN) start(); else showSignIn();
});
