// The read-only operator pane. Every value from the service is put on the page as
// text (textContent), never as HTML: subjects, URLs, and names come from agents.
"use strict";

const state = { tab: "activity", journal: [], last: 0, seen: new Set(), signedOut: false };

// The token arrives in the link's fragment, which is never sent to a server. It's kept
// in sessionStorage (this exact origin, port included) and the fragment is cleared.
const TOKEN_KEY = "purser_pane_token";
if (location.hash.startsWith("#token=")) {
  try { sessionStorage.setItem(TOKEN_KEY, decodeURIComponent(location.hash.slice(7))); } catch {}
  history.replaceState(null, "", location.pathname);
}
let TOKEN = null;
try { TOKEN = sessionStorage.getItem(TOKEN_KEY); } catch {}
const AUTH = () => ({ Authorization: `Bearer ${TOKEN}` });

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k === "title") el.title = v;
    else el.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

async function get(path) {
  const r = await fetch(path, { credentials: "omit", cache: "no-store", headers: AUTH() });
  if (r.status === 401) { signedOut(); throw new Error("signed out"); }
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

function signedOut() {
  if (state.signedOut) return;
  state.signedOut = true;
  document.getElementById("foot").textContent =
    "Not signed in. Open the link that `purser-admin pane` printed, in this tab.";
}

function ago(seconds) {
  if (seconds === null || seconds === undefined) return "";
  if (seconds < 90) return `${Math.round(seconds)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86400).toFixed(1)} d`;
}

const TONE = {
  accepted: "ok", succeeded: "ok", published: "ok", active: "ok", approved: "ok", used: "ok", enrolled: "ok",
  uncertain: "held", in_flight: "held", held: "held", pending: "warn", clock_uncertain: "warn",
  failed: "bad", cancelled: "bad", revoked: "bad", expired: "bad", declined: "bad", not_published: "bad",
  refused: "bad", voided: "bad",
};
const badge = (text) => h("span", { class: `badge ${TONE[text] || ""}` }, text);

// ---- the journal, as lines ---------------------------------------------------

function describe(e) {
  const who = e.peer || e.holder || "";
  switch (e.kind) {
    case "deny": return ["DENIED", "bad", `${who} ${e.op || ""}: ${e.reason}`];
    case "mail": return ["mail", "", `${who} → ${(e.mail?.to || []).join(", ")}: “${e.mail?.subject || ""}”`];
    case "http": return ["http", "", `${who} ${e.http?.method} ${e.http?.url}`];
    case "send": return e.http ? ["http", "", `${who} ${e.http.method} ${e.http.url}`]
      : ["send", "", `${who} → ${e.recipient}`];
    case "write": return ["write", "", `${who} ${e.object} v${e.version}`];
    case "outcome": return ["outcome", TONE[e.status] || "",
      `${e.decision}: ${e.status}${e.evidence ? ` (by ${e.evidence})` : ""}${e.reason ? ` (${e.reason})` : ""}`];
    case "mail_answer": return ["receipt", "ok", `${e.decision}: ${e.receipt}`];
    case "http_answer": return ["answer", TONE[e.service] || "", `${e.decision}: HTTP ${e.http_status} (${e.service})`];
    case "derive": return ["derive", "", `${e.parent} → ${e.child} for ${e.holder}`];
    case "invite": return ["invite", "", `${e.peer} invited (${e.invite})`];
    case "invite_redeemed": return ["enrolled", "ok", `${e.peer} enrolled with its own key (${e.invite})`];
    case "revoke": return ["revoke", "bad", `${e.grant} by ${e.by}`];
    case "approval_request": return ["ask", "warn", `${who} asks approval ${e.approval} for ${e.approval_op}`];
    case "approval": return ["approval", TONE[e.status] || "", `${e.approval}: ${e.status}`];
    case "operator": return ["operator", "", [e.action, e.grant || e.origin || e.object || e.peer || ""].join(" ")];
    case "operator_refused": return ["REFUSED", "bad", `operator asked for ${e.op}`];
    default: {
      const rest = Object.fromEntries(Object.entries(e).filter(([k]) => !["id", "kind", "seq"].includes(k)));
      return [e.kind, "", JSON.stringify(rest)];
    }
  }
}

async function pollJournal() {
  let more = true;
  while (more) {
    const page = await get(`/api/journal?after=${state.last}`);
    for (const e of page.entries) state.journal.push(e);
    state.last = page.last;
    more = page.more;
  }
  if (state.tab === "activity") renderActivity();
  if (state.tab === "denials") renderDenials();
}

function renderActivity() {
  const panel = document.getElementById("activity");
  const items = state.journal.slice(-500).reverse();
  if (!items.length) { panel.replaceChildren(h("p", { class: "empty" }, "No activity yet.")); return; }
  const list = h("ol", { class: "feed" }, items.map((e) => {
    const [label, tone, text] = describe(e);
    const fresh = !state.seen.has(e.seq);
    state.seen.add(e.seq);
    return h("li", { class: fresh && state.seen.size > items.length ? "fresh" : "" },
      h("span", { class: "id" }, e.id), h("span", { class: `kind ${tone}` }, label), h("span", { class: "text" }, text));
  }));
  panel.replaceChildren(h("h2", {}, "Live activity, newest first"), list);
}

function renderDenials() {
  const panel = document.getElementById("denials");
  const denials = state.journal.filter((e) => e.kind === "deny" || e.kind === "operator_refused");
  const counts = {};
  for (const e of denials) { const r = e.reason || `operator:${e.op}`; counts[r] = (counts[r] || 0) + 1; }
  const chips = Object.entries(counts).sort((a, b) => b[1] - a[1])
    .map(([r, n]) => h("span", { class: "chip" }, h("b", {}, n), ` ${r}`));
  panel.replaceChildren(
    h("h2", {}, "Refusals by reason"),
    chips.length ? h("div", { class: "counts" }, chips) : h("p", { class: "empty" }, "Nothing refused."),
    denials.length ? table(["Decision", "Who", "Operation", "Reason"],
      denials.slice().reverse().map((e) => [e.id, e.peer || "operator", e.op || "", e.reason || "test_only"])) : "");
}

// ---- actions: stop or observe only (D28, decision 4) --------------------------------

async function act(action, body) {
  const r = await fetch(`/api/act/${action}`, {
    method: "POST", credentials: "omit", cache: "no-store",
    headers: { "Content-Type": "application/json", "X-Purser-Pane": "act", ...AUTH() },
    body: JSON.stringify(body || {}),
  });
  if (r.status === 401) { signedOut(); throw new Error("signed out"); }
  const text = await r.text();
  let data = {};
  try { data = JSON.parse(text); } catch { data = { error: text }; }
  if (!r.ok) throw new Error(data.error || `${r.status}`);
  return data;
}

function notice(content, bad) {
  const box = document.getElementById("notice");
  box.className = `notice${bad ? " bad" : ""}`;
  box.replaceChildren(...[].concat(content));
  box.hidden = false;
}

async function run(label, action, body) {
  try {
    const result = await act(action, body);
    tick();
    return result;
  } catch (err) {
    notice(`${label}: ${err.message}`, true);
    return null;
  }
}

async function settleNow() {
  const r = await run("Settle", "settle", {});
  if (r) notice(r.settled.length ? `Settled ${r.settled.length}: ${r.settled.map((x) => `${x.decision} ${x.status}`).join(", ")}`
    : "Nothing uncertain to settle.");
}

async function stopGrant(gid) {
  const what = gid === "all" ? "every root grant, and everything under them" : `${gid} and everything under it`;
  const typed = window.prompt(`Emergency stop: revoke ${what}.\nAgents lose this authority at once. Type stop to confirm.`);
  if (typed === null) return;
  const r = await run("Emergency stop", "stop", { grant: gid, confirm: typed.trim() });
  if (r) notice(`Revoked: ${r.revoked.join(", ")}.`);
}

async function revokeSession(peer) {
  const typed = window.prompt(`Revoke ${peer}'s session: its key stops working and its connections close.\nType ${peer} to confirm.`);
  if (typed === null) return;
  const r = await run("Revoke session", "revoke_session", { peer, confirm: typed.trim() });
  if (r) notice(`${peer}'s session is revoked.`);
}

async function openPairing(person) {
  const r = await run("Open pairing", "pair", { person });
  if (!r) return;
  if (r.code) {
    notice([`Pairing for ${person}: `, h("span", { class: "code" }, r.code),
      ` valid ${ago(r.expires_in)}. Certificate ${r.certificate_sha256.slice(0, 16)}…  This code is shown once.`]);
  } else {
    notice(`${person} already has a device: this starts a recovery (D20), with its wait. ${JSON.stringify(r)}`);
  }
}

// ---- views -----------------------------------------------------------------------

function table(headers, rows) {
  return h("table", {}, h("thead", {}, h("tr", {}, headers.map((x) => h("th", {}, x)))),
    h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c))))));
}

function pool(name, p) {
  if (!p) return h("div", { class: "pool" }, name);
  const pct = (n) => `${Math.min(100, (100 * n) / Math.max(1, p.limit))}%`;
  const bar = h("span", { class: "bar" }, h("span", { class: "spent" }), h("span", { class: "reserved" }));
  bar.children[0].style.width = pct(p.spent);
  bar.children[1].style.width = pct(p.reserved);
  return h("div", { class: "pool" }, bar, `${name}: ${p.spent} spent, ${p.reserved} held, of ${p.limit}`);
}

async function renderGrants() {
  const { grants } = await get("/api/grants");
  const panel = document.getElementById("grants");
  if (!grants.length) { panel.replaceChildren(h("p", { class: "empty" }, "No grants yet.")); return; }
  const children = {};
  for (const g of grants) (children[g.parent || ""] ||= []).push(g);
  const node = (g) => {
    const list = (label, xs) => xs && xs.length ? [h("dt", {}, label), h("dd", {}, xs.join(", "))] : [];
    let stop = "";
    if (!g.parent && g.status === "active") {
      stop = h("button", { class: "btn danger" }, "Emergency stop");
      stop.addEventListener("click", () => stopGrant(g.grant));
    }
    const card = h("div", { class: `grant${g.status === "active" ? "" : " dim"}` },
      h("div", { class: "head" }, h("span", { class: "holder" }, g.holder), h("span", { class: "gid" }, g.grant),
        badge(g.status), g.status === "active" ? h("span", { class: "chip" }, `${ago(g.expires_in)} left`) : "", stop),
      h("dl", {}, list("operations", g.ops), list("documents", g.objects), list("writes", g.writes),
        list("recipients", g.recipients), list("endpoints", g.endpoints),
        Object.keys(g.pools).length ? [h("dt", {}, "budgets"),
          h("dd", {}, Object.entries(g.pools).map(([n, p]) => pool(n, p)))] : []));
    const kids = children[g.grant] || [];
    return h("li", {}, card, kids.length ? h("ul", { class: "tree" }, kids.map(node)) : "");
  };
  const all = h("button", { class: "btn danger" }, "Stop everything");
  all.addEventListener("click", () => stopGrant("all"));
  const anyActive = (children[""] || []).some((g) => g.status === "active");
  panel.replaceChildren(h("h2", {}, "Grants, from each root down"), anyActive ? h("div", { class: "form" }, all) : "",
    h("ul", { class: "tree" }, (children[""] || []).map(node)));
}

async function renderEffects() {
  const { effects } = await get("/api/effects");
  const panel = document.getElementById("effects");
  if (!effects.length) { panel.replaceChildren(h("p", { class: "empty" }, "No effects yet.")); return; }
  const what = (e) => e.mail ? `mail → ${e.mail.to.join(", ")}: “${e.mail.subject}”`
    : e.http ? `${e.http.method} ${e.http.url}` : e.recipient ? `send → ${e.recipient}` : e.op || e.kind || "";
  const answer = (e) => [e.receipt, e.service && `HTTP ${e.service.status} (${e.service.answer})`,
    e.evidence && `settled by ${e.evidence}`, e.version && `v${e.version}`].filter(Boolean).join("; ");
  panel.replaceChildren(h("h2", {}, "Effects, newest first"), table(
    ["Decision", "Agent", "What", "Outcome", "Budget", "Answer"],
    effects.slice().reverse().map((e) => [h("span", { class: "mono" }, e.decision), e.peer || "",
      what(e), badge(e.status), e.reservation === "held" ? badge("held") : e.reservation, answer(e)])));
}

async function renderApprovals() {
  const { approvals } = await get("/api/approvals");
  const panel = document.getElementById("approvals");
  if (!approvals.length) { panel.replaceChildren(h("p", { class: "empty" }, "No approval requests yet.")); return; }
  const what = (a) => a.request.to ? `mail → ${a.request.to.join(", ")}: “${a.request.subject}”`
    : a.request.url ? `${a.request.method} ${a.request.url}` : JSON.stringify(a.request);
  panel.replaceChildren(h("h2", {}, "Approval requests"), table(
    ["Approval", "Operation", "What", "Status", "Decided by", "Expires"],
    approvals.slice().reverse().map((a) => [h("span", { class: "mono" }, a.approval), a.op, what(a),
      badge(a.status), a.decided_by || "", a.status === "pending" ? ago(a.expires_in) : ""])));
}

async function renderAgents() {
  const a = await get("/api/agents");
  const panel = document.getElementById("agents");
  const section = (title, headers, rows) => [h("h2", {}, title),
    rows.length ? table(headers, rows) : h("p", { class: "empty" }, "None.")];
  const revoke = (s) => {
    const b = h("button", { class: "btn danger" }, "Revoke");
    b.addEventListener("click", () => revokeSession(s));
    return b;
  };
  // The pairing form is built once and kept, so a refresh never drops what's being typed.
  let body = document.getElementById("agents-body");
  if (!body) {
    const who = h("input", { type: "text", placeholder: "person, e.g. matt", "aria-label": "Person to pair" });
    const pair = h("button", { class: "btn" }, "Open pairing");
    pair.addEventListener("click", () => who.value.trim() && openPairing(who.value.trim()));
    body = h("div", { id: "agents-body" });
    panel.replaceChildren(h("h2", {}, "Pair a person's device"), h("div", { class: "form" }, who, pair), body);
  }
  body.replaceChildren(
    ...section("Agents with remote sessions", ["Agent", ""], a.sessions.map((s) => [s, revoke(s)])),
    ...section("People", ["Person"], a.persons.map((p) => [p])),
    ...section("Devices", ["Device", "Person", "Kind", "Status", "Added by"],
      a.devices.map((d) => [h("span", { class: "mono" }, d.device), d.person, d.kind, badge(d.status), d.added_by])),
    ...section("Invitations", ["Invitation", "Agent", "Status", "Expires"],
      a.invites.map((i) => [h("span", { class: "mono" }, i.invite), i.peer, badge(i.status),
        i.status === "pending" ? ago(i.expires_in) : ""])),
    ...section("Recoveries", ["Recovery", "Person", "Status", "Ready in"],
      a.recoveries.map((r) => [r.recovery, r.person, badge(r.status), ago(r.ready_in)])));
}

async function renderStatus() {
  const s = await get("/api/status");
  const chip = (label, value, tone) => h("span", { class: "chip" }, `${label} `, h("b", { class: tone || "" }, value));
  const listeners = Object.entries(s.listeners || {});
  const off = listeners.filter(([, l]) => !l.running).map(([name]) => name);
  const restarts = listeners.reduce((n, [, l]) => n + l.restarts, 0);
  document.getElementById("status").replaceChildren(
    chip("up", ago(s.uptime)), chip("clock", s.clock.certain ? "certain" : "uncertain", s.clock.certain ? "ok" : "warn"),
    chip("mail", s.mail), chip("grants", s.grants), chip("held", s.effects_held, s.effects_held ? "held" : ""),
    chip("root authority", s.root_authority?.mode || "interim", s.root_authority?.mode === "signed" ? "ok" : "warn"),
    chip("locker", s.locker?.available ? s.locker.backend : (s.locker?.reason || "unavailable"), s.locker?.available ? "ok" : "bad"),
    chip("listeners", off.length ? `${off.join(", ")} off` : restarts ? `on, ${restarts} restart${restarts === 1 ? "" : "s"}` : "on",
      off.length ? "bad" : restarts ? "warn" : "ok"),
    chip("pending approvals", s.approvals_pending, s.approvals_pending ? "warn" : ""),
    chip("pin", s.certificate_sha256.slice(0, 12) + "…"));
  document.getElementById("foot").textContent =
    `Read-only. ${s.remote} · journal ${s.journal_entries} entries · updated ${new Date().toLocaleTimeString()}`;
}

async function renderAccounts() {
  const { accounts } = await get("/api/accounts");
  const panel = document.getElementById("accounts");
  const kind = a => a.kind === "http" ? `HTTP ${a.config.origin}`
    : `Mail ${a.config.host}:${a.config.port} · ${a.config.from} · evidence ${a.config.imap_host || "none"}`;
  panel.replaceChildren(h("h2", {}, "Accounts"), h("p", {}, "Managed through purser-admin and the owner's device. Signed mode requires the owner to approve additions and rotations; operator revocation is an emergency stop."),
    table(["Name", "Kind / owner", "Policy", "Budget", "Credential", "Health"], accounts.map(a => [
      a.name + (a.legacy ? " (legacy)" : ""), `${kind(a)} / ${a.owner}`,
      a.policy ? JSON.stringify(a.policy) : "Named grants rooted in owner",
      a.pool ? `${a.pool.limit} limit; ${a.pool.spent} spent; ${a.pool.reserved} held` : "Grant pools",
      `v${a.credential_version ?? "?"}: ${a.status}`, a.health ? JSON.stringify(a.health) : "Not checked"
    ])));
}

// ---- beside the portal (D33-C4) ----

async function renderDevices() {
  const { devices } = await get("/api/devices");
  const panel = document.getElementById("devices");
  panel.replaceChildren(h("h2", {}, "People's devices"),
    h("p", {}, "Added and removed by each person on their own devices. Pending ones wait for the person to confirm them."),
    devices.length ? table(["Device", "Person", "Kind", "Where", "Status", "Added by"], devices.map((d) => [
      h("span", { class: "mono" }, d.device), d.person, d.kind, d.where, badge(d.status), d.added_by]))
      : h("p", { class: "empty" }, "No devices yet."));
}

async function signOut(person) {
  const who = person ? `${person}'s portal sessions` : "every portal session";
  const typed = window.prompt(`End ${who}. They can sign in again with their passkeys.
Type sign out to confirm.`);
  if (typed === null) return;
  const r = await run("Sign out", "portal_signout", { ...(person ? { person } : {}), confirm: typed.trim() });
  if (r) notice(`Ended ${r.signed_out} portal session${r.signed_out === 1 ? "" : "s"}.`);
}

async function renderPortal() {
  const { portal } = await get("/api/portal");
  const panel = document.getElementById("portal");
  if (!portal) {
    panel.replaceChildren(h("h2", {}, "Portal"), h("p", { class: "empty" }, "No portal is configured (service.json, portal)."));
    return;
  }
  const link = h("a", { href: portal.origin, target: "_blank", rel: "noopener noreferrer" }, portal.origin);
  const push = portal.push;
  panel.replaceChildren(
    h("h2", {}, "Portal"),
    h("p", {}, "People sign in at ", link, " with their own passkeys. Operator controls are only here, never there."),
    portal.listener.running ? "" : h("p", { class: "empty" },
      `Its web server is off, so nothing answers there. Trying again by itself. ${portal.listener.reason}`),
    h("h2", {}, `Signed in (${portal.sessions.length})`),
    portal.sessions.length ? table(["Person", "Device", "Signed in for", "Idle", ""], portal.sessions.map((s) => [
      s.person, h("span", { class: "mono" }, s.device), ago(s.signed_in_for), ago(s.idle),
      h("button", { class: "btn danger" }, "Sign out")]))
      : h("p", { class: "empty" }, "No one is signed in."),
    portal.sessions.length ? h("div", { class: "actions" },
      h("button", { class: "btn danger", id: "signout-all" }, "Sign everyone out")) : "",
    h("h2", {}, "Notices"),
    h("p", {}, push.available ? `Sent ${push.sent}, failed ${push.failed}, dropped ${push.dropped}.`
      : "Unavailable: the Locker can't provide the signing key."),
    push.subscriptions.length ? table(["Person", "Device", "Push service"], push.subscriptions.map((s) => [
      s.person, h("span", { class: "mono" }, s.device), s.host]))
      : h("p", { class: "empty" }, "No device has notices on."));
  const rows = panel.querySelectorAll("tbody")[0];
  if (rows && portal.sessions.length) {
    [...rows.querySelectorAll("button")].forEach((b, i) => b.addEventListener("click", () => signOut(portal.sessions[i].person)));
  }
  const all = document.getElementById("signout-all");
  if (all) all.addEventListener("click", () => signOut(null));
}

const RENDER = { accounts: renderAccounts, grants: renderGrants, effects: renderEffects, approvals: renderApprovals,
                 agents: renderAgents, devices: renderDevices, portal: renderPortal };

async function tick() {
  if (!TOKEN) signedOut();
  if (state.signedOut) return;
  try {
    await Promise.all([pollJournal(), renderStatus(), RENDER[state.tab] ? RENDER[state.tab]() : null]);
  } catch (err) {
    if (!state.signedOut) document.getElementById("foot").textContent = `Can't reach the service: ${err.message}`;
  }
}

for (const button of document.querySelectorAll(".tabs button")) {
  button.addEventListener("click", () => {
    state.tab = button.dataset.tab;
    for (const b of document.querySelectorAll(".tabs button")) b.setAttribute("aria-selected", String(b === button));
    for (const p of document.querySelectorAll(".panel")) p.hidden = p.id !== state.tab;
    tick();
  });
}

document.getElementById("settle").addEventListener("click", settleNow);
tick();
setInterval(tick, 2000);
