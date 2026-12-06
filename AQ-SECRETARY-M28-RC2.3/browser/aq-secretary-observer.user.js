// ==UserScript==
// @name         AQ-Secretary Observer (template, OFF by default)
// @namespace    aquorimera.m28
// @version      0.28.0-rc1
// @description  Observe-only: reports generation start/finish and CAPTCHA presence to the LOCAL Secretary; user-initiated export. No clicking, no form filling, no CAPTCHA interaction, no hidden endpoints.
// @match        https://arena.ai/*
// @match        https://lmarena.ai/*
// @match        https://chatgpt.com/*
// @grant        GM_xmlhttpRequest
// @connect      127.0.0.1
// @connect      localhost
// ==/UserScript==
//
// STATUS: TEMPLATE — PENDING. Selectors below are placeholders; they were NOT
// verified against live sites (no browser exists in the M28 build sandbox).
// Replaces the missing "Arena Chat Exporter"/"Smart Notifier" (MI-02/MI-03)
// only until the originals are supplied.
//
// Setup (owner): 1) set ENABLED = true; 2) paste the pairing key from
// state/browser-pairing.key into PAIRING_KEY (it stays on this machine);
// 3) enable "browser.enabled" and add the site origin to
// "browser.allowed_origins" in secretary.json.
(function () {
  "use strict";
  const ENABLED = false;
  const ENDPOINT = "http://127.0.0.1:8728/api/browser/event";
  const PAIRING_KEY = "";               // local pairing key, never commit
  const MISSION_ID = "";                // optional, e.g. AQ-M28-...
  const SELECTORS = {                   // PLACEHOLDERS — verify per site
    stopButton: 'button[aria-label*="Stop"], button[data-testid*="stop"]',
    messageArea: "main",
  };
  const CAPTCHA_HINTS = ["challenges.cloudflare.com", "recaptcha", "hcaptcha", "turnstile"];
  if (!ENABLED || !PAIRING_KEY) return;

  const ref = (location.pathname.split("/").filter(Boolean).pop() || "home").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80);
  function send(kind, extra) {
    GM_xmlhttpRequest({
      method: "POST", url: ENDPOINT,
      headers: { "Content-Type": "application/json", "X-AQ-Pairing": PAIRING_KEY, "Origin": location.origin },
      data: JSON.stringify(Object.assign({ kind, conversation_ref: ref, mission_id: MISSION_ID || undefined }, extra || {})),
    });
  }

  // Observe generation state via presence of a stop button (read-only).
  let generating = false, captchaReported = false;
  const observer = new MutationObserver(() => {
    const busy = !!document.querySelector(SELECTORS.stopButton);
    if (busy && !generating) { generating = true; send("generation-started"); }
    if (!busy && generating) { generating = false; send("generation-completed"); }
    const hasCaptcha = [...document.querySelectorAll("iframe")].some((f) => CAPTCHA_HINTS.some((h) => (f.src || "").includes(h)));
    if (hasCaptcha && !captchaReported) { captchaReported = true; send("captcha-detected"); }  // report only; never interact
    if (!hasCaptcha) captchaReported = false;
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });

  // User-initiated export: a visible button the owner clicks.
  const btn = document.createElement("button");
  btn.textContent = "Send to Secretary";
  btn.title = "Export the visible conversation text to the local AQ-Secretary inbox";
  Object.assign(btn.style, { position: "fixed", right: "12px", bottom: "12px", zIndex: 99999, padding: "6px 10px", borderRadius: "6px" });
  btn.addEventListener("click", () => {
    const area = document.querySelector(SELECTORS.messageArea) || document.body;
    const text = area.innerText.slice(0, 1900000);
    send("export", { user_initiated: true, text });
    btn.textContent = "Sent ✓"; setTimeout(() => (btn.textContent = "Send to Secretary"), 2000);
  });
  document.body.appendChild(btn);
})();
