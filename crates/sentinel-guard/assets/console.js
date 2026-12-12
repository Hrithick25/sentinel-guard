// SENTINEL local console. Every string from the API is rendered with textContent:
// tool names, descriptions and audit messages can be written by a malicious MCP server.
"use strict";

const TOKEN = location.pathname.split("/").filter(Boolean)[0] || "";
const DECISIONS = ["allow", "flag", "hold", "deny"];
let current = "overview";
let logCache = [];

async function api(path, opts = {}) {
  const res = await fetch("/api/" + path, {
    method: opts.method || "GET",
    headers: Object.assign({ Authorization: "Bearer " + TOKEN },
      opts.body !== undefined ? { "Content-Type": "application/json" } : {}),
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.status + " " + res.statusText);
  return data;
}

function el(tag, props = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c != null) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}

function pill(decision) {
  const d = (decision || "allow").toLowerCase();
  return el("span", { class: "pill " + d, text: d });
}

function when(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  return d.toLocaleDateString() === new Date().toLocaleDateString() ? d.toLocaleTimeString() : d.toLocaleString();
}

function setConn(ok, text) {
  const c = document.getElementById("conn");
  c.textContent = text;
  c.className = "conn " + (ok ? "ok" : "bad");
}

// ── overview ───────────────────────────────────────────────────────────────
function tile(label, value, note, tone) {
  return el("div", { class: "tile" + (tone ? " " + tone : "") },
    el("div", { class: "tile-label", text: label }),
    el("div", { class: "tile-value", text: String(value) }),
    note ? el("div", { class: "tile-note", text: note }) : null);
}

async function renderOverview() {
  const [s, log] = await Promise.all([api("status"), api("log?limit=500")]);
  logCache = log;
  const waiting = s.pending_calls + s.pending_changes;
  const audit = s.audit ? (s.audit.ok ? "intact" : "BROKEN") : "empty";
  document.getElementById("tiles").replaceChildren(
    tile("Waiting for you", waiting, waiting ? "open Approvals" : "nothing held", waiting ? "warn" : ""),
    tile("Policy", s.policy.preset, s.policy.mode === "shadow" ? "shadow mode: not blocking" : "enforcing", s.policy.mode === "shadow" ? "warn" : ""),
    tile("Pinned tools", s.pinned_tools, "definitions under rug-pull watch"),
    tile("Audit log", s.audit ? s.audit.records : 0, "hash chain " + audit, s.audit && !s.audit.ok ? "bad" : ""),
    tile("Classifier", s.classifier_model_present ? "available" : "not installed", "opt-in: SENTINEL_ML=1"),
    tile("Version", s.version, s.data_dir));

  const counts = { allow: 0, flag: 0, hold: 0, deny: 0 };
  const rules = new Map();
  for (const r of log) {
    const d = (r.body && r.body.decision) || "allow";
    if (d in counts) counts[d]++;
    for (const f of (r.body && r.body.findings) || []) rules.set(f.rule, (rules.get(f.rule) || 0) + 1);
  }
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const mix = document.getElementById("mix");
  mix.replaceChildren(...DECISIONS.map(d => {
    const pct = total ? (100 * counts[d]) / total : 0;
    return el("div", { class: "mix-row" },
      el("span", { class: "mix-label" }, pill(d)),
      el("span", { class: "bar" }, barFill(d, pct)),
      el("span", { class: "num", text: String(counts[d]) }));
  }));
  document.getElementById("mix-note").textContent = total ? `last ${total} audited events` : "No audited events yet. Run an agent through `sentinel run`.";
  const top = [...rules.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  document.querySelector("#top-rules tbody").replaceChildren(...(top.length ? top.map(([r, n]) =>
    el("tr", {}, el("td", {}, el("code", { text: r })), el("td", { class: "num", text: String(n) })))
    : [el("tr", {}, el("td", { colspan: "2", class: "muted", text: "No findings yet." }))]));
  badge(waiting);
}

// CSP forbids inline style attributes; setting the CSSOM property is allowed.
function barFill(d, pct) {
  const f = el("span", { class: "fill " + d });
  f.style.width = pct.toFixed(1) + "%";
  return f;
}

function badge(n) {
  const b = document.getElementById("badge");
  b.hidden = !n;
  b.textContent = String(n);
}

// ── approvals ──────────────────────────────────────────────────────────────
async function approve(id, button) {
  button.disabled = true;
  try {
    const r = await api("approve", { method: "POST", body: { id } });
    toast(r.message, "ok");
  } catch (e) {
    toast(e.message, "bad");
  }
  render();
}

async function renderApprovals() {
  const p = await api("pending");
  const items = [];
  for (const c of p.calls) {
    items.push(el("div", { class: "card item" },
      el("div", { class: "item-head" }, pill("hold"), el("strong", { text: c.tool }), el("span", { class: "muted", text: " on " + c.server_id })),
      el("ul", { class: "reasons" }, (c.reasons || []).map(r => el("li", { text: r }))),
      el("div", { class: "actions" }, el("button", { class: "primary", text: "Approve this call once", onclick: e => approve(c.id, e.target) }),
        el("span", { class: "muted", text: "Leave it to keep it blocked." }))));
  }
  for (const c of p.changes) {
    items.push(el("div", { class: "card item" },
      el("div", { class: "item-head" }, pill("deny"), el("strong", { text: "Changed definition: " + c.tool }), el("span", { class: "muted", text: " on " + c.server_id })),
      el("div", { class: "diff" },
        el("div", {}, el("h3", { text: "Before (approved)" }), el("pre", { text: JSON.stringify(c.before, null, 2) })),
        el("div", {}, el("h3", { text: "After (waiting)" }), el("pre", { text: JSON.stringify(c.after, null, 2) }))),
      el("div", { class: "actions" }, el("button", { class: "primary", text: "Accept new definition", onclick: e => approve(c.id, e.target) }))));
  }
  document.getElementById("pending-list").replaceChildren(...(items.length ? items
    : [el("div", { class: "empty", text: "Nothing is waiting. Held calls and changed tools appear here." })]));
  badge(p.calls.length + p.changes.length);
}

// ── activity ───────────────────────────────────────────────────────────────
function describe(b) {
  const kind = (b.operation || b.event || b.kind || "").replaceAll("_", " ");
  const tool = b.tool || ((b.findings || []).find(f => f.tool) || {}).tool;
  return tool ? kind + " · " + tool : kind;
}

async function renderActivity() {
  const [log, v] = await Promise.all([api("log?limit=300"), api("verify")]);
  document.getElementById("verify").textContent = v.ok ? `hash chain verified (${v.records} records)` : "hash chain BROKEN: the log was altered";
  const filter = document.getElementById("filter").value;
  const rows = log.filter(r => !filter || ["flag", "hold", "deny"].includes((r.body || {}).decision));
  document.querySelector("#log tbody").replaceChildren(...(rows.length ? rows.map(r => {
    const b = r.body || {};
    const why = (b.findings || []).map(f => f.rule + ": " + f.message).join("\n");
    return el("tr", {},
      el("td", { class: "nowrap", text: when(r.ts_ms) }),
      el("td", { text: b.server || "" }),
      el("td", { text: describe(b) }),
      el("td", {}, pill(b.shadow_decision ? "allow" : b.decision), b.shadow_decision ? el("span", { class: "muted", text: " shadow: " + b.shadow_decision }) : null),
      el("td", { class: "why", text: why }));
  }) : [el("tr", {}, el("td", { colspan: "5", class: "muted", text: "No events." }))]));
}

// ── servers ────────────────────────────────────────────────────────────────
async function setQuarantine(name, on, button) {
  button.disabled = true;
  try {
    await api("quarantine", { method: "POST", body: { name, quarantined: on } });
    toast(on ? `${name} is quarantined: running sessions stop and it will not start again.` : `${name} is released.`, on ? "bad" : "ok");
  } catch (e) {
    toast(e.message, "bad");
  }
  render();
}

async function renderServers() {
  const data = await api("servers");
  const clients = data.clients;
  const cards = clients.map(c => el("div", { class: "card" },
    el("h2", {}, c.client, el("span", { class: "muted small", text: "  " + c.path })),
    !c.readable ? el("p", { class: "muted", text: "Not plain JSON; skipped." }) :
      el("table", { class: "tbl" },
        el("thead", {}, el("tr", {}, ["Server", "Protected", "Transport", "Launches", "Issues", ""].map(h => el("th", { text: h })))),
        el("tbody", {}, c.servers.map(s => el("tr", {},
          el("td", {}, el("strong", { text: s.name })),
          el("td", {}, el("span", { class: "pill " + (s.protected ? "allow" : "flag"), text: s.protected ? "yes" : "no" })),
          el("td", { text: s.transport }),
          el("td", {}, el("code", { text: s.launch })),
          el("td", {}, s.issues.length ? el("ul", { class: "reasons" }, s.issues.map(i => el("li", { text: `[${i.severity}] ${i.message}` }))) : el("span", { class: "muted", text: "none" })),
          el("td", { class: "nowrap" }, s.quarantined
            ? el("span", {}, el("span", { class: "pill deny", title: s.quarantined, text: "quarantined" }), " ", el("button", { class: "link", text: "Release", onclick: e => setQuarantine(s.name, false, e.target) }))
            : el("button", { class: "link danger", text: "Quarantine", onclick: e => setQuarantine(s.name, true, e.target) }))))))));
  const known = new Set(clients.flatMap(c => c.servers.map(s => s.name)));
  const extra = Object.entries(data.quarantined || {}).filter(([n]) => !known.has(n));
  if (extra.length) cards.push(el("div", { class: "card" }, el("h2", { text: "Other quarantined servers" }),
    el("ul", { class: "reasons" }, extra.map(([n, why]) => el("li", {}, el("strong", { text: n }), " ", el("span", { class: "muted", text: why }), " ",
      el("button", { class: "link", text: "Release", onclick: e => setQuarantine(n, false, e.target) }))))));
  document.getElementById("server-list").replaceChildren(...(cards.length ? cards
    : [el("div", { class: "empty", text: "No MCP client configs found on this machine." })]));
}

// ── sessions ───────────────────────────────────────────────────────────────
async function renderSessions() {
  const sessions = await api("sessions");
  document.getElementById("session-list").replaceChildren(...(sessions.length ? sessions.map(s => el("div", { class: "card" },
    el("h2", {}, s.session, el("span", { class: "muted small", text: `  ${s.server} · ${s.events} events · idle ${s.idle_s}s` })),
    el("div", { class: "chips" },
      chips("Untrusted input from", s.untrusted_sources), chips("Private data from", s.private_sources), chips("Injection seen in", s.injection_sources, "bad")),
    el("div", { class: "chips" }, s.tools.map(t => el("span", { class: "chip", text: `${t.tool} ×${t.calls}` })))))
    : [el("div", { class: "empty", text: "No SDK sessions yet. See sdk/python/README.md." })]));
}

function chips(label, items, tone) {
  if (!items || !items.length) return null;
  return el("div", {}, el("span", { class: "muted", text: label + ": " }), items.map(i => el("span", { class: "chip " + (tone || ""), text: i })));
}

// ── policy ─────────────────────────────────────────────────────────────────
async function renderPolicy() {
  const p = await api("policy");
  document.getElementById("preset").value = p.preset;
  document.getElementById("mode").value = p.mode;
  document.getElementById("hosts").value = (p.allow_hosts || []).join("\n");
}

async function savePolicy() {
  const body = {
    preset: document.getElementById("preset").value,
    mode: document.getElementById("mode").value,
    allow_hosts: document.getElementById("hosts").value.split(/\s+/).map(h => h.trim()).filter(Boolean),
  };
  const out = document.getElementById("saved");
  try {
    await api("policy", { method: "PUT", body });
    out.textContent = "Saved.";
  } catch (e) {
    out.textContent = e.message;
  }
}

// ── shell ──────────────────────────────────────────────────────────────────
function toast(text, tone) {
  const t = el("div", { class: "toast " + (tone || ""), text });
  document.body.append(t);
  setTimeout(() => t.remove(), 4000);
}

const RENDER = { overview: renderOverview, approvals: renderApprovals, activity: renderActivity, servers: renderServers, sessions: renderSessions, policy: renderPolicy };

async function render() {
  try {
    await RENDER[current]();
    setConn(true, "connected");
  } catch (e) {
    setConn(false, e.message);
  }
}

function show(tab) {
  current = tab;
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === tab);
  for (const s of document.querySelectorAll("main .tab")) s.classList.toggle("active", s.id === tab);
  history.replaceState(null, "", "#" + tab);
  render();
}

document.addEventListener("DOMContentLoaded", () => {
  for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => show(b.dataset.tab));
  document.getElementById("save").addEventListener("click", savePolicy);
  document.getElementById("filter").addEventListener("change", render);
  const start = location.hash.slice(1);
  show(RENDER[start] ? start : "overview");
  // Live refresh, except on the policy form (it would overwrite what you are typing).
  setInterval(() => { if (current !== "policy" && !document.hidden) render(); }, 3000);
});
