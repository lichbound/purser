// The read-only operator pane. Every value from the service is put on the page as
// text (textContent), never as HTML: subjects, URLs, and names come from agents.
"use strict";

const state = { tab: "activity", journal: [], last: 0, seen: new Set(), signedOut: false };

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
  const r = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  if (r.status === 401) { signedOut(); throw new Error("signed out"); }
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

function signedOut() {
  if (state.signedOut) return;
  state.signedOut = true;
  document.getElementById("foot").textContent =
    "Signed out. Open the link that `purser-admin pane` printed.";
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
    const card = h("div", { class: `grant${g.status === "active" ? "" : " dim"}` },
      h("div", { class: "head" }, h("span", { class: "holder" }, g.holder), h("span", { class: "gid" }, g.grant),
        badge(g.status), g.status === "active" ? h("span", { class: "chip" }, `${ago(g.expires_in)} left`) : ""),
      h("dl", {}, list("operations", g.ops), list("documents", g.objects), list("writes", g.writes),
        list("recipients", g.recipients), list("endpoints", g.endpoints),
        Object.keys(g.pools).length ? [h("dt", {}, "budgets"),
          h("dd", {}, Object.entries(g.pools).map(([n, p]) => pool(n, p)))] : []));
    const kids = children[g.grant] || [];
    return h("li", {}, card, kids.length ? h("ul", { class: "tree" }, kids.map(node)) : "");
  };
  panel.replaceChildren(h("h2", {}, "Grants, from each root down"), h("ul", { class: "tree" }, (children[""] || []).map(node)));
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
  panel.replaceChildren(
    ...section("Agents with remote sessions", ["Agent"], a.sessions.map((s) => [s])),
    ...section("People", ["Person"], a.persons.map((p) => [p])),
    ...section("Devices", ["Device", "Person", "Kind", "Status", "Added by"],
      a.devices.map((d) => [h("span", { class: "mono" }, d.device), d.person, d.kind, badge(d.status), d.added_by])),
    ...section("Invitations", ["Invitation", "Agent", "Status", "Expires"],
      a.invites.map((i) => [h("span", { class: "mono" }, i.invite), i.peer, badge(i.status),
        i.status === "open" ? ago(i.expires_in) : ""])),
    ...section("Recoveries", ["Recovery", "Person", "Status", "Ready in"],
      a.recoveries.map((r) => [r.recovery, r.person, badge(r.status), ago(r.ready_in)])));
}

async function renderStatus() {
  const s = await get("/api/status");
  const chip = (label, value, tone) => h("span", { class: "chip" }, `${label} `, h("b", { class: tone || "" }, value));
  document.getElementById("status").replaceChildren(
    chip("up", ago(s.uptime)), chip("clock", s.clock.certain ? "certain" : "uncertain", s.clock.certain ? "ok" : "warn"),
    chip("mail", s.mail), chip("grants", s.grants), chip("held", s.effects_held, s.effects_held ? "held" : ""),
    chip("pending approvals", s.approvals_pending, s.approvals_pending ? "warn" : ""),
    chip("pin", s.certificate_sha256.slice(0, 12) + "…"));
  document.getElementById("foot").textContent =
    `Read-only. ${s.remote} · journal ${s.journal_entries} entries · updated ${new Date().toLocaleTimeString()}`;
}

const RENDER = { grants: renderGrants, effects: renderEffects, approvals: renderApprovals, agents: renderAgents };

async function tick() {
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

tick();
setInterval(tick, 2000);
