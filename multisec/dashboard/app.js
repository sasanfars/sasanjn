/* Multi-Secretary dashboard (RC2.3 design system + msec.css). Simulated data only. */
const $ = (s) => document.querySelector(s);
let TOKEN = sessionStorage.getItem("ms-token") || "";

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { "Authorization": "Bearer " + TOKEN, "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  if (res.status === 401) { showLogin("Token invalid."); throw new Error("unauthorized"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.status);
  return data;
}

function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function pill(state) { return `<span class="pill s-${esc(state)}">${esc(state)}</span>`; }
function dept(dept) { return `<span class="dept-badge dept-${esc(dept)}">${esc(dept)}</span>`; }

function showLogin(err) {
  $("#login").classList.remove("hidden"); $("#app").classList.add("hidden"); $("#tabs").classList.add("hidden");
  $("#login-error").textContent = err || "";
}
function showApp() {
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); $("#tabs").classList.remove("hidden");
}

let STATE = null;

async function refresh() {
  try {
    STATE = await api("/api/ms/state");
    render();
    showApp();
  } catch (e) { /* handled */ }
}

function render() {
  if (!STATE) return;
  $("#ver").textContent = STATE.version;
  $("#estop-btn").classList.toggle("active", STATE.estop.active);
  $("#estop-btn").textContent = STATE.estop.active ? "E-STOP ACTIVE" : "E-STOP";

  const total = STATE.missions.length;
  const done = STATE.missions.filter(m => m.state === "completed").length;
  const openConf = STATE.conflicts.filter(c => c.state === "open").length;
  $("#stats").innerHTML = [
    ["Secretaries", `${STATE.secretaries.filter(s => s.state === "active").length}/${STATE.secretaries.length} active`],
    ["Missions", `${done}/${total} completed`],
    ["Evidence rows", STATE.evidence_count],
    ["Open conflicts", openConf],
    ["Pending approvals", STATE.approvals.length],
    ["Audit", STATE.audit_head.ok ? `OK (${STATE.audit_head.entries})` : "TAMPERED"],
  ].map(([label, v]) => `<div class="stat"><span>${esc(label)}</span><b>${esc(v)}</b></div>`).join("");

  const byDept = {};
  for (const m of STATE.missions) (byDept[m.dept] ||= []).push(m);
  $("#ov-missions-body").innerHTML = Object.keys(byDept).sort().map(d =>
    `<p>${dept(d)} ${byDept[d].map(m => `${esc(m.mission_id)} ${pill(m.state)}`).join(" · ")}</p>`).join("") || "—";

  const blockers = [
    ...STATE.conflicts.map(c => `conflict #${c.id} ${pill(c.state)} — ${esc(c.subject)} (${esc(c.requester)} vs ${esc(c.owner || "—")})`),
    ...STATE.jobs.filter(j => j.state === "failed" || j.state === "blocked").map(j => `job ${j.job_id} ${pill(j.state)} — ${esc(j.mission_id)}: ${esc((j.error || "").slice(0, 120))}`),
    ...STATE.estop.active ? ["<b>E-STOP latched</b> — all operations refused until the owner clears it"] : [],
  ];
  $("#ov-blockers-body").innerHTML = blockers.map(b => `<p>${b}</p>`).join("") || "none";

  $("#sec-body").innerHTML = `<table><tr><th>ID</th><th>Department</th><th>Title</th><th>State</th><th>Jobs done</th><th>Simulated</th></tr>` +
    STATE.secretaries.map(s => `<tr><td><b>${esc(s.sec_id)}</b></td><td>${dept(s.dept)}</td><td>${esc(s.title)}</td>
      <td>${pill(s.state)}</td><td>${s.jobs_done}</td><td>${s.simulated ? '<span class="sim-flag">SIMULATED</span>' : "no"}</td></tr>`).join("") + `</table>`;

  $("#msg-body").innerHTML = STATE.messages.length ? `<table><tr><th>#</th><th>From→To</th><th>Kind</th><th>Subject</th><th>State</th><th>Reply</th></tr>` +
    STATE.messages.map(m => `<tr><td>${m.id}</td><td>${esc(m.from_sec)}→${esc(m.to_sec)}</td><td>${esc(m.kind)}</td>
      <td>${esc(m.subject)}</td><td>${pill(m.state)}</td><td class="muted">${esc((m.reply || "—").slice(0, 80))}</td></tr>`).join("") + `</table>` : "none";

  $("#mission-body").innerHTML = `<table><tr><th>Mission</th><th>Dept</th><th>Title</th><th>State</th><th>Attempts</th></tr>` +
    STATE.missions.map(m => `<tr><td>${esc(m.mission_id)}</td><td>${dept(m.dept)}</td><td>${esc(m.title)}</td>
      <td>${pill(m.state)}</td><td>${m.attempts}</td></tr>`).join("") + `</table>` || "—";

  $("#approval-body").innerHTML = STATE.approvals.length ? `<table><tr><th>#</th><th>Action</th><th>Requested by</th><th>Decide</th></tr>` +
    STATE.approvals.map(a => `<tr><td>${a.id}</td><td>${esc(a.action)}</td><td>${esc(a.requested_by)}</td>
      <td><button class="small" onclick="decide(${a.id}, true)">Approve</button>
      <button class="small deny" onclick="decide(${a.id}, false)">Reject</button></td></tr>`).join("") + `</table>` : "none";

  $("#budget-body").innerHTML = `<table><tr><th>Dept</th><th>Model</th><th>Tool</th></tr>` +
    STATE.budgets.map(b => `<tr><td>${dept(b.dept)}</td><td>${b.model_used}/${b.model_units_max}</td>
      <td>${b.tool_used}/${b.tool_units_max}</td></tr>`).join("") + `</table>`;

  $("#activation-body").innerHTML = `<table><tr><th>Sec</th><th>State</th><th>Last active</th><th>Jobs</th></tr>` +
    STATE.secretaries.map(s => `<tr><td>${esc(s.sec_id)}</td><td>${pill(s.state)}</td>
      <td class="muted">${s.last_active ? new Date(s.last_active * 1000).toISOString().slice(11, 19) : "—"}</td>
      <td>${s.jobs_done}</td></tr>`).join("") + `</table>`;

  $("#product-body").innerHTML = STATE.products.length ? `<table><tr><th>Product</th><th>Dept</th><th>QA</th><th>Release</th><th>Open defects</th></tr>` +
    STATE.products.map(p => `<tr><td>${esc(p.name)}</td><td>${dept(p.dept)}</td><td>${pill(p.qa_state)}</td>
      <td>${pill(p.release_state)}</td><td>${p.open_defects}</td></tr>`).join("") +
      `</table><p class="sim-flag">Release authorization is OWNER-ONLY and never automatic.</p>` : "none";

  $("#eval-body").innerHTML = STATE.evaluations.length ? `<table><tr><th>Eval</th><th>Provider</th><th>Model</th><th>Capability</th><th>Score</th><th>Verdict</th></tr>` +
    STATE.evaluations.map(e => `<tr><td>${esc(e.eval_id)}</td><td>${esc(e.provider)}</td><td>${esc(e.model)}</td>
      <td>${esc(e.capability)}</td><td>${e.score}</td><td>${pill(e.verdict)} <span class="sim-flag">${esc(e.label)}</span></td></tr>`).join("") + `</table>` : "none";

  const kn = STATE.knowledge && STATE.knowledge.counts ? STATE.knowledge.counts : {};
  $("#kn-body").innerHTML = Object.keys(kn).length ? Object.entries(kn).map(([s, n]) => `${pill(s)}: ${n}`).join(" · ") : "none";

  $("#report-body").innerHTML = STATE.reports.length ? `<table><tr><th>Report</th><th>Dept</th><th>Kind</th><th>Title</th><th>SHA-256</th></tr>` +
    STATE.reports.map(r => `<tr><td>${esc(r.report_id)}</td><td>${dept(r.dept)}</td><td>${esc(r.kind)}</td>
      <td>${esc(r.title)}</td><td class="muted">${esc(r.evidence_sha256.slice(0, 16))}…</td></tr>`).join("") + `</table>` : "none";
}

window.decide = async function (id, approve) {
  try {
    await api("/api/ms/approval", { method: "POST", body: JSON.stringify({ id, approve, reason: "dashboard" }) });
    await refresh();
  } catch (e) { alert(String(e)); }
};

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  TOKEN = $("#token").value.trim();
  try { await api("/api/ms/state"); sessionStorage.setItem("ms-token", TOKEN); showApp(); await refresh(); }
  catch (err) { $("#login-error").textContent = "Invalid token."; }
});
$("#logout").addEventListener("click", () => { sessionStorage.removeItem("ms-token"); TOKEN = ""; showLogin(""); });
$("#refresh").addEventListener("click", () => refresh());
$("#estop-btn").addEventListener("click", async () => {
  const action = STATE && STATE.estop.active ? "clear" : "raise";
  if (!confirm(action === "raise" ? "Raise EMERGENCY STOP? All secretary operations are refused until you clear it." : "Clear the emergency stop?")) return;
  try { await api("/api/ms/estop", { method: "POST", body: JSON.stringify({ action, reason: "dashboard" }) }); await refresh(); }
  catch (e) { alert(String(e)); }
});
$("#demo-btn").addEventListener("click", async () => {
  try {
    await api("/api/ms/demo", { method: "POST", body: "{}" });
    $("#demo-note").textContent = "§8 synthetic workflow submitted LIVE — missions appear below; the SEC-00 consolidated report follows automatically. (Full isolated validation incl. restart recovery: `python -m multisec demo`.)";
  } catch (e) { $("#demo-note").textContent = "Failed: " + e; }
});
document.querySelectorAll("nav button").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach(x => x.classList.remove("active"));
  b.classList.add("active");
  document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
  document.querySelector("#tab-" + b.dataset.tab).classList.remove("hidden");
}));

if (TOKEN) { refresh().catch(() => {}); } else { showLogin(""); }
setInterval(() => { if (TOKEN && STATE) refresh().catch(() => {}); }, 5000);
