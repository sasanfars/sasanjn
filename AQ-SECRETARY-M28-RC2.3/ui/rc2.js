// AQ-Secretary RC2 desktop panels (modules K-R). Extends PANELS from app.js; same-origin API only.
"use strict";

async function ops() {
  const [res, jobs, sched] = await Promise.all([api("/api/ops/resources"), api("/api/ops/jobs"), api("/api/ops/schedules")]);
  $("#ops-res").textContent = JSON.stringify({ ...res, agents: undefined }, null, 2);
  const cols = [["id", "#"], ["kind", "Kind"], ["mission_id", "Mission"], ["agent_id", "Agent"], ["status", "Status", pill],
    ["attempts", "Tries"], ["irreversible", "Irrev.", (v) => (v ? "⚠" : "")], ["wait_reason", "Waiting for"], ["last_error", "Last error"]];
  $("#ops-unknown").innerHTML = table(jobs.filter((j) => j.status === "unknown"), cols, (j) =>
    `<button class="small" data-uj="${j.id}" data-out="succeeded">It succeeded</button> <button class="small" data-uj="${j.id}" data-out="failed">It failed</button>` +
    ` <button class="small deny" data-uj="${j.id}" data-out="retry">Retry (I verified)</button>`);
  $("#ops-jobs").innerHTML = table(jobs.filter((j) => j.status !== "unknown").slice(0, 100), cols, (j) =>
    (j.status === "queued" ? `<button class="small deny" data-cj="${j.id}">Cancel</button>` : ""));
  $("#ops-sched").innerHTML = table(sched, [["name", "Name"], ["kind", "Kind"], ["interval_seconds", "Every s"], ["daily_at", "Daily"], ["last_slot", "Last slot"], ["enabled", "On"]]);
  $("#ops-agents").innerHTML = table(res.agents, [["agent_id", "Agent"], ["available", "Available", (v) => (v ? "✔" : "✗")], ["reason", "Reason"], ["since", "Since"]]);
}

async function browserctl() {
  const v = await api("/api/browser");
  const prof = Object.entries(v.profiles || {}).map(([n, p]) =>
    `  ${n}  agent=${p.agent}  domains=${(p.allowed_domains || []).join(", ")}  actions=${(p.allowed_actions || []).join(", ")}`).join("\n");
  $("#bc-state").textContent = `controller: ${v.enabled ? "ENABLED" : "disabled"}   emergency stop: ${v.estop ? "ENGAGED" : "off"}\n` +
    `denied (service has not permitted automation): ${(v.denied_domains || []).join(", ") || "-"}\nprofiles:\n${prof || "  (none)"}`;
  const sel = $("#bc-profile"); const cur = sel.value;
  sel.innerHTML = Object.keys(v.profiles).map((p) => `<option>${esc(p)}</option>`).join(""); if (cur) sel.value = cur;
  $("#bc-sessions").innerHTML = table(v.sessions, [["session_id", "Session"], ["profile", "Profile"], ["agent_id", "Agent"], ["mission_id", "Mission"],
    ["state", "State", pill], ["alive", "Alive", (x) => (x ? "✔" : "✗")], ["restarts", "Restarts"], ["last_url", "Last URL"]], (s) => s.state === "closed" ? "" :
    `<button class="small" data-bs="${esc(s.session_id)}" data-op="recheck">Re-check</button> <button class="small" data-bs="${esc(s.session_id)}" data-op="screenshot">View</button> ` +
    (s.state === "manual-auth" ? `<button class="small" data-bs="${esc(s.session_id)}" data-op="manual-auth/end">Authentication complete</button> `
      : `<button class="small" data-bs="${esc(s.session_id)}" data-op="manual-auth/begin">Manual sign-in</button> `) +
    `<button class="small deny" data-bs="${esc(s.session_id)}" data-op="close">Close</button>`);
  $("#bc-steps").innerHTML = table(v.steps_unknown, [["step_key", "Step"], ["session_id", "Session"], ["action", "Action"], ["state", "State", pill], ["detail", "Detail"]],
    (s) => `<button class="small" data-st="${esc(s.step_key)}" data-out="succeeded">Went through</button> <button class="small deny" data-st="${esc(s.step_key)}" data-out="failed">Did not happen</button>`);
  $("#bc-challenges").innerHTML = table(await api("/api/challenges?state=open"), [["id", "#"], ["kind", "Kind"], ["vendor", "Vendor"], ["mission_id", "Mission"], ["session_id", "Session"], ["url", "URL"], ["created_at", "At"]]);
  $("#bc-downloads").innerHTML = table(v.downloads, [["at", "At"], ["session_id", "Session"], ["name", "File"], ["state", "State", pill], ["sha256", "SHA-256", short], ["size", "Bytes"], ["archive_status", "Archive"]]);
  $("#bc-actions").innerHTML = table(v.recent_actions, [["at", "At"], ["session_id", "Session"], ["actor", "Actor"], ["action", "Action"], ["target", "Target"], ["decision", "Decision", pill], ["reason", "Reason"], ["page_url", "Page"]]);
}

async function remote() {
  const d = await api("/api/devices");
  $("#pair-form button").disabled = !d.enabled;
  if (!d.enabled) $("#pair-code").textContent = "Remote access is disabled (remote.enabled=false in secretary.json).";
  $("#devices").innerHTML = table(d.devices, [["device_id", "Device"], ["name", "Name"], ["scopes", "Scopes", (v) => esc(v.join(", "))], ["revoked", "Revoked", (v) => (v ? "⛔" : "")],
    ["failures", "Failures"], ["paired_at", "Paired"], ["last_seen_at", "Last seen"]], (x) => (x.revoked ? "" : `<button class="small deny" data-rv="${esc(x.device_id)}">Revoke</button>`));
}

async function gateway() {
  const g = await api("/api/gateway");
  $("#gw-stats").textContent = JSON.stringify({ deliveries: g.stats, routes: g.routes }, null, 2);
  $("#gw-history").innerHTML = table(g.history, [["id", "#"], ["created_at", "At"], ["source", "Source"], ["kind", "Kind"], ["priority", "Prio", pill], ["title", "Title"], ["repeat_count", "x"], ["mission_id", "Mission"]]);
  $("#gw-deliveries").innerHTML = table(g.deliveries.slice(0, 100), [["notification_id", "Notif"], ["target", "Target"], ["status", "Status", pill], ["attempts", "Tries"], ["receipt_at", "Receipt"], ["last_error", "Error"]]);
}

async function rcdefects() {
  const d = await api("/api/defects");
  $("#df-summary").textContent = JSON.stringify(d.summary, null, 2);
  $("#df-list").innerHTML = table(d.defects, [["defect_id", "ID"], ["severity", "Sev", pill], ["scope", "Scope"], ["component", "Component"], ["title", "Title"],
    ["rc2_status", "RC2 status", pill], ["reported_by", "Reporter"], ["verified_by", "Verifier"], ["regression_tests", "Tests", (v) => esc((v || []).join(", "))],
    ["flags", "Flags", (v) => esc((v || []).join(", "))]], (x) => `<button class="small" data-df="${esc(x.defect_id)}">Update…</button>`);
}

async function recovery() {
  $("#rec-events").innerHTML = table(await api("/api/recovery"), [["at", "At"], ["trigger", "Trigger"], ["kind", "Kind"], ["target", "Target"], ["action", "Action"], ["outcome", "Outcome", pill]]);
}

async function apipool() {
  $("#ap-list").innerHTML = table(await api("/api/apipool"), [["id", "Provider"], ["transport", "Transport"], ["authorized", "Authorized", (v) => (v ? "✔" : "✗")],
    ["data_classes_allowed", "Classes", (v) => esc((v || []).join(","))], ["budget", "Budget"], ["spent", "Spent"], ["health", "Circuit", (v) => (v && v.open_until > Date.now() / 1000 ? "open" : "closed")], ["failover_allowed", "Failover"]]);
}

Object.assign(PANELS, { ops, browserctl, remote, gateway, rcdefects, recovery, apipool });

async function estopState() {
  try { const s = await api("/api/state"); $("#estop-btn").classList.toggle("active", !!s.estop); $("#estop-btn").textContent = s.estop ? "E-STOP ACTIVE · clear" : "E-STOP"; } catch (e) { /* login */ }
}
setInterval(() => { if (TOKEN && !document.hidden) estopState(); }, 4000);

document.addEventListener("click", async (ev) => {
  const t = ev.target;
  try {
    if (t.id === "estop-btn") {
      if (t.classList.contains("active")) { if (confirm("Clear the emergency stop? Automation resumes.")) await api("/api/browser/estop/clear", {}); }
      else if (confirm("EMERGENCY STOP: halt all browser automation and job execution now?")) await api("/api/browser/estop", { reason: "desktop emergency stop" });
      await estopState(); await refresh();
    } else if (t.dataset.uj) { await api(`/api/ops/jobs/${t.dataset.uj}/resolve`, { outcome: t.dataset.out, note: prompt("Note (what did you check?)") || "" }); await refresh(); }
    else if (t.dataset.cj) { await api(`/api/ops/jobs/${t.dataset.cj}/cancel`, {}); await refresh(); }
    else if (t.id === "ops-run") { await api("/api/ops/run-once", {}); await refresh(); }
    else if (t.dataset.pz) { ev.preventDefault(); await api(`/api/missions/${encodeURIComponent($("#pz-mid").value.trim())}/${t.dataset.pz}`, { reason: "desktop" }); await refresh(); }
    else if (t.dataset.bs) {
      const r = await api(`/api/browser/sessions/${t.dataset.bs}/${t.dataset.op}`, {});
      if (t.dataset.op === "screenshot") { $("#bc-shot").src = `data:${r.mime};base64,${r.data}`; $("#bc-shot").classList.remove("hidden"); }
      else $("#bc-out").textContent = JSON.stringify(r, null, 2);
      await refresh();
    } else if (t.dataset.st) { await api(`/api/browser/steps/${encodeURIComponent(t.dataset.st)}/resolve`, { outcome: t.dataset.out }); await refresh(); }
    else if (t.dataset.rv) { if (confirm("Revoke device " + t.dataset.rv + "?")) await api(`/api/devices/${t.dataset.rv}/revoke`, {}); await refresh(); }
    else if (t.id === "df-import-btn") { $("#df-summary").textContent = JSON.stringify(await api("/api/defects/import", JSON.parse($("#df-import").value || "{}")), null, 2); await refresh(); }
    else if (t.dataset.df) {
      const to = prompt("New status (triaged, reproduced, root-caused, fix-proposed, fix-verified, integrated, rejected, deferred, duplicate) - blank to only add fields:") || null;
      const body = { to, note: prompt("Note:") || "" };
      const rc = prompt("Root cause (optional):"); if (rc) body.root_cause = rc;
      const pc = prompt("Proposed correction (optional):"); if (pc) body.proposed_correction = pc;
      const rt = prompt("Regression tests, comma separated (optional):"); if (rt) body.regression_tests = rt.split(",").map((s) => s.trim()).filter(Boolean);
      await api(`/api/defects/${encodeURIComponent(t.dataset.df)}/update`, body); await refresh();
    } else if (t.id === "rec-run") { await api("/api/recovery/run", {}); await refresh(); }
  } catch (e) { alert(e.message); }
});

const on = (id, fn) => $(id).addEventListener("submit", async (e) => { e.preventDefault(); try { await fn(e); await refresh(); } catch (err) { alert(err.message); } });
on("#sched-form", () => api("/api/ops/schedules", { name: $("#sc-name").value.trim(), kind: $("#sc-kind").value,
  interval_seconds: $("#sc-int").value ? Number($("#sc-int").value) : null, daily_at: $("#sc-daily").value.trim() || null }));
on("#avail-form", () => api(`/api/agents/${encodeURIComponent($("#av-agent").value.trim())}/availability`, { available: $("#av-state").value === "1", reason: $("#av-reason").value }));
on("#bc-open", async () => { $("#bc-out").textContent = JSON.stringify(await api("/api/browser/sessions",
  { profile: $("#bc-profile").value, mission_id: $("#bc-mission").value.trim() || null, manual_auth: $("#bc-manual").checked }), null, 2); });
on("#bc-act", async () => {
  const body = { action: $("#bc-action").value, args: JSON.parse($("#bc-args").value || "{}"), step_key: $("#bc-step").value.trim() || null };
  $("#bc-out").textContent = JSON.stringify(await api(`/api/browser/sessions/${encodeURIComponent($("#bc-sid").value.trim())}/act`, body), null, 2);
});
on("#pair-form", async () => {
  const scopes = [...document.querySelectorAll("#pair-form input:checked")].map((i) => i.value);
  const r = await api("/api/devices/pairing", { scopes });
  $("#pair-code").textContent = `${r.code}  (valid ${r.expires_in}s · ${r.scopes.join(", ")})`;
});
on("#gw-test", () => api("/api/gateway/test", { title: $("#gw-title").value, priority: $("#gw-prio").value }));
