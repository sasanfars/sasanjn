/* AQ-PET Mobile (PWA). No AI model, no third-party scripts, no external requests.
   Auth: per-device HMAC-SHA256 key (non-extractable WebCrypto key in IndexedDB) signing
   METHOD\npath\nts\nnonce\nsession\nsha256(body) - see aqsec/remote.py. */
"use strict";

const $ = (s) => document.querySelector(s);
const enc = new TextEncoder();
const PRIO = {low: 10, normal: 20, high: 30, critical: 40};
const SOUNDS = {
  off: [], soft: [[520, 90]], default: [[660, 110], [880, 110]], chime: [[784, 140], [988, 140], [1175, 200]],
  alarm: [[880, 160], [440, 160], [880, 160], [440, 160], [880, 300]],
};
let state = {device: null, session: null, timer: null, unread: 0, scopes: [], lastStatus: null};

// ---------- IndexedDB (device key + history) ----------
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open("aqpet", 1);
    r.onupgradeneeded = () => { r.result.createObjectStore("kv"); r.result.createObjectStore("history", {keyPath: "id"}); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function kv(op, key, val) {
  const db = await idb();
  return new Promise((res, rej) => {
    const t = db.transaction("kv", op === "get" ? "readonly" : "readwrite").objectStore("kv");
    const r = op === "get" ? t.get(key) : op === "put" ? t.put(val, key) : t.delete(key);
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function hist(op, item) {
  const db = await idb();
  return new Promise((res, rej) => {
    const t = db.transaction("history", op === "all" ? "readonly" : "readwrite").objectStore("history");
    const r = op === "all" ? t.getAll() : op === "put" ? t.put(item) : t.clear();
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}

// ---------- signing ----------
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
async function signedFetch(path, payload, useSession = true) {
  const body = JSON.stringify(payload || {});
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = hex(crypto.getRandomValues(new Uint8Array(12)));
  const session = useSession ? (state.session || "") : "";
  const bodyHash = hex(await crypto.subtle.digest("SHA-256", enc.encode(body)));
  const canon = ["POST", path, ts, nonce, session, bodyHash].join("\n");
  const sig = hex(await crypto.subtle.sign("HMAC", state.device.key, enc.encode(canon)));
  const r = await fetch(path, {method: "POST", body, cache: "no-store", headers: {
    "Content-Type": "application/json", "X-AQ-Device": state.device.device_id, "X-AQ-Ts": ts, "X-AQ-Nonce": nonce,
    "X-AQ-Session": session, "X-AQ-Sig": sig}});
  const data = await r.json().catch(() => ({}));
  return {status: r.status, data};
}
let opening = null;  // single-flight: concurrent callers share one session open (a newer session supersedes older ones)
function openSession() {
  if (!opening) {
    opening = (async () => {
      const r = await signedFetch("/api/remote/session", {}, false);
      if (r.status !== 200) throw new Error(r.data.error || "session refused");
      state.session = r.data.session;
    })().finally(() => { opening = null; });
  }
  return opening;
}
async function call(action, params = {}, retry = true) {
  if (!state.session) await openSession();
  let r = await signedFetch("/api/remote/call", {action, params});
  if (r.status === 401 && retry && /invalid-session/.test(r.data.error || "")) {
    if (opening) await opening; else await openSession();
    return call(action, params, false);
  }
  if (r.status === 401 && /revoked|unknown-device|expired-device/.test(r.data.error || "")) { await forget(true); }
  if (r.status !== 200) throw new Error(r.data.error || ("HTTP " + r.status));
  if (r.data.result && r.data.result.confirm_required) return confirmFlow(r.data.result);
  return r.data.result;
}
async function confirmFlow(req) {
  const ok = await ask(`Confirm on this device:\n\n${req.summary}\n\n(expires in ${req.expires_in}s)`);
  if (!ok) return {cancelled: true};
  const r = await signedFetch("/api/remote/confirm", {confirm_id: req.confirm_id});
  if (r.status !== 200) throw new Error(r.data.error || "confirmation failed");
  return r.data.result;
}

// ---------- UI helpers ----------
function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function btn(label, fn, cls) { const b = el("button", cls, label); b.onclick = async () => { b.disabled = true; try { await fn(); } catch (e) { toast(e.message); } finally { b.disabled = false; } }; return b; }
function toast(msg) { $("#conn").textContent = msg; setTimeout(() => refreshConn(), 4000); }
function ask(text) {
  return new Promise((res) => { $("#confirm-text").textContent = text; const d = $("#confirm"); d.onclose = () => res(d.returnValue === "ok"); d.showModal(); });
}
function refreshConn() { $("#conn").textContent = state.session ? "connected" : "offline"; }
function show(id, on) { $(id).classList.toggle("hidden", !on); }
function tab(name) {
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll("main section").forEach((s) => s.classList.toggle("hidden", s.dataset.panel !== name));
  if (name === "alerts") { state.unread = 0; badge(); }
  loaders[name] && loaders[name]().catch((e) => toast(e.message));
}
function badge() { const b = $("#badge"); b.textContent = state.unread; b.classList.toggle("hidden", !state.unread); }

// ---------- sound (WebAudio tones, no media files) ----------
let audio;
function play(name) {
  const seq = SOUNDS[name] || []; if (!seq.length) return;
  audio = audio || new (window.AudioContext || window.webkitAudioContext)();
  let t = audio.currentTime;
  for (const [f, ms] of seq) {
    const o = audio.createOscillator(), g = audio.createGain();
    o.frequency.value = f; g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.25, t + 0.01);
    g.gain.exponentialRampToValueAtTime(0.0001, t + ms / 1000); o.connect(g).connect(audio.destination); o.start(t); o.stop(t + ms / 1000 + 0.02);
    t += ms / 1000 + 0.04;
  }
}
const soundPrefs = () => JSON.parse(localStorage.getItem("aqpet.sounds") || '{"normal":"soft","high":"default","critical":"alarm"}');

// ---------- character ----------
function applyCharacter(appearance) {
  const c = localStorage.getItem("aqpet.char") || "server";
  const pet = $("#pet"), img = $("#pet-img"), face = $("#pet-face");
  pet.style.background = (appearance && appearance.color) || "#5b6b7a";
  pet.className = "pet " + ({bounce: "bounce", shake: "shake", pulse: "pulse"}[(appearance || {}).animation] || "");
  if (c.startsWith("data:image/")) { img.src = c; show("#pet-img", true); face.classList.add("hidden"); return; }
  show("#pet-img", false); face.classList.remove("hidden");
  face.textContent = c === "server" ? ((appearance && appearance.emoji) || "🫧") : c;
}

// ---------- data loaders ----------
async function loadStatus() {
  const s = await call("status");
  state.lastStatus = s;
  const p = s.pet || {};
  applyCharacter(p.appearance);
  $("#pet-label").textContent = `${(p.appearance || {}).label || p.state || "Idle"}${p.cause ? " · " + p.cause : ""}`;
  const st = $("#status"); st.replaceChildren();
  const c = s.counts || {};
  st.append(el("div", null, `Missions: ${c.missions ?? "-"} · waiting for you: ${c.waiting_human ?? 0}`),
    el("div", null, `Jobs queued: ${c.jobs_queued ?? 0} · unknown outcome: ${c.jobs_unknown ?? 0}`),
    el("div", null, `Open challenges: ${c.open_challenges ?? 0} · pending approvals: ${c.pending_approvals ?? 0}`),
    el("div", s.estop ? "err" : "muted", s.estop ? "EMERGENCY STOP ACTIVE (clear on desktop)" : "Automation running normally"));
  $("#estop").classList.toggle("active", !!s.estop);
  const iv = $("#intervention"); iv.replaceChildren();
  for (const ch of s.challenges || []) {
    const card = el("div", "card need");
    card.append(el("b", null, `Human verification needed: ${ch.kind}`),
      el("div", "meta", `${ch.mission_id || "no mission"} · ${ch.host || ""}`),
      el("div", "small", "Complete the check yourself in the dedicated browser profile on the desktop. Automation for this mission is paused; others continue."));
    if (state.scopes.includes("missions.control") && ch.session_id)
      card.append(btn("I completed it - re-check", async () => { const r = await call("challenge.recheck", {session_id: ch.session_id}); toast("re-check: " + (r.challenge_state || r.challenge.kind)); loadStatus(); }));
    iv.append(card);
  }
}
async function loadAlerts() {
  const items = (await hist("all")).sort((a, b) => b.id - a.id).slice(0, 200);
  const ul = $("#alerts"); ul.replaceChildren();
  for (const n of items) {
    const li = el("li", "p-" + n.priority);
    li.append(el("div", null, n.title), el("div", "meta", `${n.priority} · ${n.kind} · ${n.source} · ${n.created_at || ""}${n.repeat_count > 1 ? " · x" + n.repeat_count : ""}`));
    if (n.body) li.append(el("div", "small", n.body));
    if (!n.acked) { const a = el("div", "actions"); a.append(btn("Acknowledge", async () => { await call("notification.receipt", {delivery_id: n.delivery_id, status: "acked"}); n.acked = true; await hist("put", n); loadAlerts(); }, "ghost")); li.append(a); }
    ul.append(li);
  }
  if (!items.length) ul.append(el("li", "muted", "No notifications yet."));
}
async function loadMissions() {
  const ms = await call("missions"); const ul = $("#missions"); ul.replaceChildren();
  for (const m of ms) {
    const li = el("li"); const lanes = Object.entries(m.lanes || {}).map(([k, v]) => `${k}:${v.state}`).join(" ");
    li.append(el("div", null, `${m.mission_id} - ${m.title}`), el("div", "meta", `${m.state}${m.paused ? " · PAUSED" : ""}${lanes ? " · " + lanes : ""} · ${m.assignee || "unassigned"}`));
    if (state.scopes.includes("missions.control")) {
      const a = el("div", "actions");
      a.append(m.paused ? btn("Resume", async () => { await call("mission.resume", {mission_id: m.mission_id}); loadMissions(); })
        : btn("Pause", async () => { await call("mission.pause", {mission_id: m.mission_id, reason: "paused from mobile"}); loadMissions(); }, "ghost"));
      li.append(a);
    }
    ul.append(li);
  }
  if (!ms.length) ul.append(el("li", "muted", "No missions."));
}
async function loadAgents() {
  const as = await call("agents"); const ul = $("#agents"); ul.replaceChildren();
  for (const a of as) { const li = el("li"); li.append(el("div", null, a.name || a.agent_id), el("div", "meta", `${a.agent_id} · ${a.status}`)); ul.append(li); }
}
async function loadApprovals() {
  const ul = $("#approvals"); ul.replaceChildren();
  if (!state.scopes.includes("approve")) { ul.append(el("li", "muted", "This device was paired without the 'approve' permission.")); }
  const ap = await call("approvals");
  for (const a of ap) {
    const li = el("li", "p-high"); li.append(el("div", null, `#${a.id} ${a.action}`), el("div", "meta", `requested by ${a.requested_by} · ${a.created_at}`));
    const act = el("div", "actions");
    if (a.remote_decidable && state.scopes.includes("approve")) {
      act.append(btn("Approve", async () => { await call("approval.decide", {id: a.id, approve: true}); loadApprovals(); }),
        btn("Reject", async () => { await call("approval.decide", {id: a.id, approve: false}); loadApprovals(); }, "danger"));
    } else act.append(el("span", "small muted", "Desktop decision required"));
    li.append(act); ul.append(li);
  }
  if (!ap.length) ul.append(el("li", "muted", "Nothing to approve."));
}
const loaders = {alerts: async () => { await loadStatus(); await loadAlerts(); }, missions: loadMissions, agents: loadAgents, approvals: loadApprovals, settings: loadSettings};

async function poll() {
  if (!state.device) return;
  try {
    if (!state.session) await openSession();
    refreshConn();
    const items = await call("notifications", {limit: 50});
    const prefs = soundPrefs(); let loudest = null;
    for (const n of items) {
      await call("notification.receipt", {delivery_id: n.delivery_id, status: "delivered"});
      await hist("put", {...n, received_at: new Date().toISOString(), acked: false});
      state.unread++;
      if (!loudest || PRIO[n.priority] > PRIO[loudest.priority]) loudest = n;
      if ((document.hidden || PRIO[n.priority] >= PRIO.high) && Notification.permission === "granted" && navigator.serviceWorker.controller)
        navigator.serviceWorker.controller.postMessage({type: "notify", title: n.title, body: n.body, priority: n.priority,
          tag: "aq-" + n.id, tab: "alerts", silent: prefs[n.priority] === "off"});
    }
    if (loudest) play(prefs[loudest.priority] || (loudest.priority === "low" ? "off" : "soft"));
    badge();
    if (!$("section[data-panel=alerts]").classList.contains("hidden")) await loaders.alerts();
  } catch (e) { $("#conn").textContent = "offline (" + e.message + ")"; state.session = null; }
}
function startPolling() {
  clearInterval(state.timer);
  state.timer = setInterval(poll, document.hidden ? 60000 : 15000);
  poll();
}

// ---------- settings ----------
async function loadSettings() {
  const prefs = soundPrefs();
  for (const p of ["normal", "high", "critical"]) {
    const s = $("#snd-" + p); s.replaceChildren(...Object.keys(SOUNDS).map((k) => { const o = el("option", null, k); o.value = k; return o; })); s.value = prefs[p];
    s.onchange = () => { const v = soundPrefs(); v[p] = s.value; localStorage.setItem("aqpet.sounds", JSON.stringify(v)); };
  }
  const d = state.device;
  $("#device-info").textContent = `${d.name} · ${d.device_id} · permissions: ${state.scopes.join(", ")}`;
  $("#char").value = (localStorage.getItem("aqpet.char") || "server").startsWith("data:") ? "server" : (localStorage.getItem("aqpet.char") || "server");
}
async function saveSettings() {
  const r = await call("settings.update", {sleep: {enabled: $("#sleep-on").checked, start: $("#sleep-start").value, end: $("#sleep-end").value,
    utc_offset_minutes: -new Date().getTimezoneOffset()}, min_priority: $("#min-prio").value});
  $("#settings-msg").textContent = "saved" + (r.sleep.enabled ? ` · sleeping ${r.sleep.start}-${r.sleep.end}` : "");
}

// ---------- pairing ----------
async function pair(ev) {
  ev.preventDefault(); $("#pair-err").textContent = "";
  try {
    const r = await fetch("/api/remote/pair", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({code: $("#pair-code").value.trim(), device_name: $("#pair-name").value.trim()})});
    const d = await r.json();
    if (r.status !== 200) throw new Error(d.error || "pairing failed");
    const key = await crypto.subtle.importKey("raw", b64urlToBytes(d.device_key), {name: "HMAC", hash: "SHA-256"}, false, ["sign"]);
    state.device = {device_id: d.device_id, key, scopes: d.scopes, name: $("#pair-name").value.trim()};
    d.device_key = null;  // drop the raw key material
    await kv("put", "device", state.device);
    await boot();
  } catch (e) { $("#pair-err").textContent = e.message; }
}
async function forget(remote) {
  await kv("del", "device"); await hist("clear"); state = {...state, device: null, session: null};
  if (remote) alert("This device was revoked or expired on the Secretary. Pair again from the desktop.");
  location.reload();
}

// ---------- boot ----------
async function boot() {
  const secure = window.isSecureContext && window.crypto && crypto.subtle;
  show("#secure-warn", !secure);
  state.device = await kv("get", "device").catch(() => null);
  const paired = !!state.device;
  show("#pair", !paired); show("#tabs", paired); show("#main", paired); show("#estop", paired);
  if (!paired) { $("#pet-label").textContent = "Not paired"; return; }
  state.scopes = state.device.scopes || [];
  show("#estop", state.scopes.includes("estop"));
  tab((location.hash || "#alerts").slice(1));
  startPolling();
}

document.addEventListener("DOMContentLoaded", () => {
  $("#pair-form").onsubmit = pair;
  document.querySelectorAll("nav button").forEach((b) => (b.onclick = () => tab(b.dataset.tab)));
  $("#estop").onclick = async () => {
    if (!(await ask("EMERGENCY STOP: halt all browser automation and job execution now?\n\nClearing it is only possible on the desktop."))) return;
    try { await call("estop", {reason: "mobile emergency stop"}); toast("emergency stop active"); loadStatus(); } catch (e) { toast(e.message); }
  };
  $("#save-settings").onclick = () => saveSettings().catch((e) => toast(e.message));
  $("#snd-test").onclick = () => { const p = soundPrefs(); play(p.normal); setTimeout(() => play(p.high), 700); setTimeout(() => play(p.critical), 1600); };
  $("#char").onchange = () => { localStorage.setItem("aqpet.char", $("#char").value); applyCharacter((state.lastStatus || {}).pet?.appearance); };
  $("#char-file").onchange = (e) => {
    const f = e.target.files[0]; if (!f || f.size > 300000) return toast("image must be under 300 KB");
    const r = new FileReader(); r.onload = () => { localStorage.setItem("aqpet.char", r.result); applyCharacter((state.lastStatus || {}).pet?.appearance); }; r.readAsDataURL(f);
  };
  $("#char-reset").onclick = () => { localStorage.removeItem("aqpet.char"); applyCharacter((state.lastStatus || {}).pet?.appearance); };
  $("#notif-perm").onclick = () => Notification.requestPermission().then((p) => toast("notifications: " + p));
  $("#unpair").onclick = async () => { if (await ask("Forget this device locally? (Revoke it on the desktop too.)")) forget(false); };
  $("#clear-history").onclick = async () => { await hist("clear"); loadAlerts(); };
  let deferred; window.addEventListener("beforeinstallprompt", (e) => { e.preventDefault(); deferred = e; show("#install", true); });
  $("#install").onclick = () => deferred && deferred.prompt();
  document.addEventListener("visibilitychange", () => state.device && startPolling());
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/ui/mobile/sw.js", {scope: "/ui/mobile/"});
    navigator.serviceWorker.addEventListener("message", (e) => e.data && e.data.type === "open-tab" && tab(e.data.tab));
  }
  boot();
});
