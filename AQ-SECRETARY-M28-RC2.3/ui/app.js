// AQ-Secretary control UI — vanilla JS, same-origin relative API calls only.
"use strict";
const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let TOKEN = sessionStorage.getItem("aq-token") || "";
let SOUND = localStorage.getItem("aq-sound") !== "off";
let lastNoteId = Number(sessionStorage.getItem("aq-last-note") || 0);
let currentTab = "overview";

async function api(path, body) {
  const opt = { headers: { "X-AQ-Token": TOKEN } };
  if (body !== undefined) { opt.method = "POST"; opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { showLogin("Token rejected."); throw new Error("unauthorized"); }
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

function table(rows, cols, extra) {
  if (!rows || !rows.length) return '<p class="muted">None.</p>';
  let h = "<table><tr>" + cols.map((c) => `<th>${esc(c[1])}</th>`).join("") + (extra ? "<th></th>" : "") + "</tr>";
  for (const r of rows) {
    h += "<tr>" + cols.map(([k, , fmt]) => `<td>${fmt ? fmt(r[k], r) : esc(typeof r[k] === "object" ? JSON.stringify(r[k]) : r[k])}</td>`).join("");
    h += extra ? `<td>${extra(r)}</td>` : "";
    h += "</tr>";
  }
  return h + "</table>";
}
const pill = (v) => `<span class="pill s-${esc(v)}">${esc(v)}</span>`;
const short = (v) => (v && v.length > 16 ? `<code title="${esc(v)}">${esc(v.slice(0, 12))}…</code>` : esc(v));

// ---- sound & desktop notifications (local only, no external services) ----
let audioCtx;
function tone(freq, ms) {
  if (!SOUND) return;
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const o = audioCtx.createOscillator(), g = audioCtx.createGain();
    o.frequency.value = freq; g.gain.value = 0.06; o.connect(g); g.connect(audioCtx.destination);
    o.start(); setTimeout(() => o.stop(), ms);
  } catch (e) { /* audio unavailable */ }
}
function desktopNotify(n) {
  if (!("Notification" in window)) return;
  if (Notification.permission === "granted") new Notification(`AQ-Secretary: ${n.kind}`, { body: n.title });
}

// ---- PET ----
let lastPetState = "";
function renderPet(p) {
  const el = $("#pet"), a = p.appearance || {};
  el.className = "pet " + (a.animation || "breathe");
  el.style.background = a.color || "#5b6b7a";
  $("#pet-emoji").textContent = a.emoji || "•";
  $("#pet-label").textContent = `${a.label || p.state}${p.cause ? " — " + p.cause : ""}`;
  if (p.state !== lastPetState && lastPetState && a.sound && a.sound.type === "tone") tone(a.sound.freq, a.sound.ms);
  lastPetState = p.state;
}

// ---- panels ----
async function overview() {
  const s = await api("/api/state");
  renderPet(s.pet);
  const labels = { agents: "Agents", missions: "Missions", pending_approvals: "Pending approvals", unacked_notifications: "Unread notifications",
    archive_items: "Archive items", quarantined: "Quarantined", transfers_open: "Open transfers", open_blockers: "Release blockers", security_events: "Security events" };
  $("#counts").innerHTML = Object.entries(s.counts).map(([k, v]) => `<div class="stat"><b>${esc(v)}</b><span>${esc(labels[k] || k)}</span></div>`).join("");
  $("#ov-human").innerHTML = table(s.pending_human, [["id", "#"], ["action", "Action"], ["mission_id", "Mission"], ["state", "State", pill], ["created_at", "Since"]]);
  $("#ov-notes").innerHTML = table(s.notifications.slice(0, 10), [["at", "At"], ["kind", "Kind"], ["severity", "Sev", pill], ["title", "Title"]]);
  for (const n of s.notifications.slice().reverse()) {
    if (n.id > lastNoteId) { lastNoteId = n.id; if (lastNoteId && ["critical", "high", "warning"].includes(n.severity)) desktopNotify(n); }
  }
  sessionStorage.setItem("aq-last-note", lastNoteId);
}

async function agents() {
  const [list, inv] = await Promise.all([api("/api/agents"), api("/api/inventory")]);
  $("#agents").innerHTML = table(list, [["agent_id", "ID"], ["display", "Agent"], ["status", "Status", pill],
    ["verified", "Verified", (v) => (v ? "✔ evidence" : "✗ claim only")], ["channels", "Channels", (v) => esc((v || []).map((c) => `${c.kind}:${c.name}`).join(" | "))],
    ["permissions_profile", "Profile"], ["limits", "Limits"]]);
  const sel = $("#route-agent");
  if (!sel.options.length) sel.innerHTML = list.map((a) => `<option>${esc(a.agent_id)}</option>`).join("");
  $("#inventory").innerHTML = table(inv, [["component", "Component"], ["present", "Present", (v) => (v ? "✔" : "—")], ["dir", "Configured dir"],
    ["files", "Files (sha256)", (v) => (v || []).map((f) => `${esc(f.file)} ${f.sha256 ? short(f.sha256) : "missing"}`).join("<br>")]]);
}

async function missions() {
  const list = await api("/api/missions");
  const next = { created: ["authorized", "failed"], authorized: ["assigned", "failed"], assigned: ["running", "waiting-human", "failed"],
    running: ["waiting-human", "completed", "failed"], "waiting-human": ["running", "failed"], "temporarily-unobservable": ["running", "failed"],
    completed: ["evidence-received", "failed"], failed: ["evidence-received"], "evidence-received": ["independently-accepted", "failed"] };
  $("#missions").innerHTML = table(list, [["mission_id", "Mission"], ["title", "Title"], ["state", "State", pill], ["assignee", "Assignee"],
    ["accepted_by", "Accepted by"], ["evidence", "Evidence", (v) => (v || []).map((e) => short(e.sha256)).join(" ")], ["version", "v"]],
    (m) => (next[m.state] || []).map((t) => `<button class="small" data-mt="${esc(m.mission_id)}" data-to="${esc(t)}" data-v="${m.version}">${esc(t)}</button>`).join(" "));
}

async function approvals() {
  const list = await api("/api/approvals");
  $("#approvals").innerHTML = table(list, [["id", "#"], ["action", "Action"], ["params", "Parameters"], ["requested_by", "By"], ["state", "State", pill], ["consumed", "Used"]],
    (a) => (a.state === "pending" ? `<button class="small" data-ap="${a.id}" data-ok="1">Approve</button> <button class="small deny" data-ap="${a.id}" data-ok="0">Deny</button>` : ""));
}

async function transfers() {
  $("#transfers").innerHTML = table(await api("/api/transfers"), [["id", "#"], ["item_name", "Item"], ["route", "Route"], ["destination", "Destination"],
    ["state", "State", pill], ["attempts", "Tries"], ["remote_id", "Remote"], ["remote_md5", "MD5", short], ["error", "Error"]]);
}

async function archive() {
  $("#archive").innerHTML = table(await api("/api/archive"), [["id", "#"], ["name", "Name"], ["status", "Status", pill], ["sha256", "SHA-256", short],
    ["size", "Bytes"], ["mission_id", "Mission"], ["classification", "Class"], ["version", "Ver"], ["reasons", "Reasons"], ["untrusted_flags", "Flags"]]);
}

async function qa() {
  const d = await api("/api/qa");
  $("#qa-adapter").textContent = JSON.stringify(d.adapter, null, 2);
  $("#defects").innerHTML = table(d.defects, [["defect_id", "ID"], ["product", "Product"], ["severity", "Sev", pill], ["status", "Status", pill],
    ["release_blocker", "Blocker", (v) => (v ? "⛔" : "")], ["title", "Title"]]);
  $("#qa-runs").innerHTML = table(d.runs, [["run_id", "Run"], ["status", "Adapter status"], ["exit_code", "Exit"], ["seal_ok", "Seal", (v) => (v ? "✔" : "✗")],
    ["sums_ok", "Sums", (v) => (v ? "✔" : "✗")], ["files", "Files"], ["verdict", "Secretary verdict", pill]]);
  $("#pbt").innerHTML = table(d.pbt, [["tool", "Tool"], ["product", "Product"], ["file_name", "File"], ["file_sha256", "SHA-256", short], ["result", "Result", pill]]);
  const products = [...new Set(d.defects.map((x) => x.product))];
  const gates = await Promise.all(products.map((p) => api("/api/qa/gate/" + encodeURIComponent(p))));
  $("#gates").innerHTML = table(gates, [["product", "Product"], ["decision", "Decision", pill], ["blockers", "Blockers", (v) => esc((v || []).map((b) => b.defect_id).join(", "))]]);
}

async function notifications() {
  $("#notifications").innerHTML = table(await api("/api/notifications"), [["id", "#"], ["at", "At"], ["kind", "Kind"], ["severity", "Sev", pill], ["title", "Title"], ["acknowledged", "Ack"]],
    (n) => (n.acknowledged ? "" : `<button class="small" data-ack="${n.id}">Ack</button>`));
}
async function models() { $("#models").textContent = JSON.stringify(await api("/api/models"), null, 2); }
async function health() { $("#health").textContent = JSON.stringify(await api("/api/health"), null, 2); }
async function security() {
  const s = await api("/api/security");
  $("#audit").textContent = JSON.stringify({ verify: s.audit_verify, tail: s.audit_tail.slice(0, 15) }, null, 2);
  $("#sec-events").innerHTML = table(s.events, [["id", "#"], ["at", "At"], ["kind", "Kind"], ["severity", "Sev", pill], ["detail", "Detail"]]);
  $("#profiles").textContent = JSON.stringify({ require_approval: s.require_approval, profiles: s.profiles }, null, 2);
}

const PANELS = { overview, agents, missions, approvals, transfers, archive, qa, notifications, models, health, security };
async function refresh() {
  try { await overview(); if (currentTab !== "overview") await PANELS[currentTab](); } catch (e) { if (e.message !== "unauthorized") console.warn(e); }
}

// ---- events ----
document.addEventListener("click", async (ev) => {
  const t = ev.target;
  try {
    if (t.dataset.tab) {
      document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b === t));
      document.querySelectorAll("[data-panel]").forEach((p) => p.classList.toggle("hidden", p.dataset.panel !== t.dataset.tab));
      currentTab = t.dataset.tab; await refresh();
    } else if (t.dataset.ap) {
      await api(`/api/approvals/${t.dataset.ap}/decide`, { approve: t.dataset.ok === "1", reason: "decided in UI" }); await refresh();
    } else if (t.dataset.mt) {
      const body = { to: t.dataset.to, expected_version: Number(t.dataset.v), reason: "operator via UI" };
      if (t.dataset.to === "assigned") body.assignee = prompt("Assignee agent id?") || "";
      if (t.dataset.to === "evidence-received") body.evidence_sha256 = (prompt("SHA-256 of stored archive item(s), comma separated") || "").split(",").map((s) => s.trim()).filter(Boolean);
      await api(`/api/missions/${encodeURIComponent(t.dataset.mt)}/transition`, body); await refresh();
    } else if (t.dataset.ack) { await api(`/api/notifications/${t.dataset.ack}/ack`, {}); await refresh(); }
    else if (t.id === "scan-inbox") { await api("/api/archive/scan", {}); await refresh(); }
    else if (t.id === "process-transfers") { await api("/api/transfers/process", {}); await refresh(); }
    else if (t.id === "pet-ack") { await api("/api/pet/ack", {}); await refresh(); }
    else if (t.id === "sound-toggle") { SOUND = !SOUND; localStorage.setItem("aq-sound", SOUND ? "on" : "off"); t.textContent = SOUND ? "🔔" : "🔕"; }
    else if (t.id === "logout") { sessionStorage.removeItem("aq-token"); TOKEN = ""; showLogin(""); }
  } catch (e) { alert(e.message); }
});

$("#mission-form").addEventListener("submit", async (e) => {
  e.preventDefault(); $("#m-err").textContent = "";
  try { await api("/api/missions", { mission_id: $("#m-id").value.trim(), title: $("#m-title").value.trim() }); e.target.reset(); await refresh(); }
  catch (err) { $("#m-err").textContent = err.message; }
});
$("#route-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = new URLSearchParams({ agent: $("#route-agent").value, classification: $("#route-class").value, direction: $("#route-dir").value, size: $("#route-size").value });
  $("#route-out").textContent = JSON.stringify(await api("/api/route?" + q), null, 2);
});
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault(); TOKEN = $("#token").value.trim();
  try { await api("/api/state"); sessionStorage.setItem("aq-token", TOKEN); showApp(); }
  catch (err) { $("#login-error").textContent = "Invalid token."; }
});

function showLogin(msg) { $("#login").classList.remove("hidden"); $("#tabs").classList.add("hidden"); $("#main").classList.add("hidden"); $("#login-error").textContent = msg || ""; }
async function showApp() {
  $("#login").classList.add("hidden"); $("#tabs").classList.remove("hidden"); $("#main").classList.remove("hidden");
  $("#sound-toggle").textContent = SOUND ? "🔔" : "🔕";
  if ("Notification" in window && Notification.permission === "default") Notification.requestPermission().catch(() => {});
  try { const h = await api("/api/health"); $("#ver").textContent = "v" + h.version; } catch (e) { return; }
  await refresh();
}
if (TOKEN) showApp(); else showLogin("");
setInterval(() => { if (TOKEN && !document.hidden) refresh(); }, 4000);
