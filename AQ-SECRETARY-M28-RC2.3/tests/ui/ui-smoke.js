// AQ-Secretary RC2 desktop + mobile PWA smoke test in a real headless browser (optional regression test).
// Covers: all desktop tabs render without JS/HTTP errors, gateway test notification, pairing code -> phone pairing
// (WebCrypto HMAC request signing in the page), service-worker control, signed status/notifications, desktop sees the
// device, phone E-STOP reaches the desktop, operator clears it. Regression for ARENA-RC2-002 / ARENA-RC2-003.
// Usage (against a RUNNING test instance with remote.enabled=true; never against production):
//   npm ci --prefix tools/browser            # provides playwright-core
//   BASE=http://127.0.0.1:8728 TOKEN_FILE=state/operator.token node tests/ui/ui-smoke.js
// Optional: AQ_CHROMIUM (executable), AQ_BROWSER_CHANNEL (msedge|chrome), AQ_CHROMIUM_ARGS, AQ_CHROMIUM_ENV (JSON).
const path = require('path');
const { chromium } = require(process.env.AQ_PLAYWRIGHT_CORE || path.join(__dirname, '../../tools/browser/node_modules/playwright-core'));
const fs = require('fs');
const BASE = process.env.BASE || 'http://127.0.0.1:8729';
const TOKEN = fs.readFileSync(process.env.TOKEN_FILE, 'utf8').trim();
const OUT = process.env.OUT || fs.mkdtempSync(path.join(require('os').tmpdir(), 'aq-ui-smoke-'));
fs.mkdirSync(OUT, { recursive: true });
const problems = [];
function watch(page, label) {
  page.on('pageerror', (e) => problems.push(`${label} pageerror: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') problems.push(`${label} console: ${m.text()}`); });
  page.on('response', (r) => { if (r.status() >= 400) problems.push(`${label} HTTP ${r.status()} ${r.request().method()} ${r.url()}`); });
}
(async () => {
  const LAUNCH = { headless: true };
  if (process.env.AQ_CHROMIUM) LAUNCH.executablePath = process.env.AQ_CHROMIUM;
  if (process.env.AQ_BROWSER_CHANNEL) LAUNCH.channel = process.env.AQ_BROWSER_CHANNEL;
  if (process.env.AQ_CHROMIUM_ARGS) LAUNCH.args = process.env.AQ_CHROMIUM_ARGS.split(' ').filter(Boolean);
  if (process.env.AQ_CHROMIUM_ENV) LAUNCH.env = { ...process.env, ...JSON.parse(process.env.AQ_CHROMIUM_ENV) };
  const browser = await chromium.launch(LAUNCH);
  // ---- desktop
  const desk = await (await browser.newContext({ viewport: { width: 1400, height: 900 } })).newPage();
  watch(desk, 'desktop'); desk.setDefaultTimeout(10000);
  await desk.goto(BASE + '/');
  await desk.fill('#token', TOKEN);
  await desk.press('#token', 'Enter');
  await desk.waitForSelector('#tabs', { state: 'visible' });
  await desk.waitForTimeout(800);
  const tabs = await desk.$$eval('[data-tab]', (els) => els.map((e) => e.dataset.tab));
  const report = { tabs: {} };
  desk.on('crash', () => problems.push('desktop CRASH'));
  for (const t of tabs) {
    await desk.click(`[data-tab="${t}"]`);
    await desk.waitForTimeout(700);
    const txt = (await desk.locator(`[data-panel="${t}"]`).innerText().catch(() => '')).trim();
    report.tabs[t] = { chars: txt.length, error: /Error:|\bundefined\b|\bNaN\b|\[object Object\]/.test(txt) ? txt.match(/.{0,60}(Error:|\bundefined\b|\bNaN\b|\[object Object\]).{0,60}/)[0] : null };
    if (['ops', 'browserctl', 'remote', 'gateway', 'rcdefects', 'recovery', 'apipool'].includes(t)) await desk.screenshot({ path: `${OUT}/desk-${t}.png` });
  }
  // gateway test notification via UI
  await desk.click('[data-tab="gateway"]');
  await desk.fill('#gw-title', 'UI smoke: QA run completed');
  await desk.selectOption('#gw-prio', 'high').catch(() => {});
  await desk.click('#gw-test button[type="submit"], #gw-test button');
  await desk.waitForTimeout(800);
  report.gw_history_has_test = (await desk.locator('#gw-history').innerText()).includes('UI smoke');
  // pairing code via UI
  await desk.click('[data-tab="remote"]');
  await desk.click('#pair-form button[type="submit"], #pair-form button');
  await desk.waitForFunction(() => /[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{2}/.test(document.querySelector('#pair-code').innerText), null, { timeout: 5000 });
  const code = (await desk.locator('#pair-code').innerText()).match(/[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{2}/)[0];
  report.pair_code_shown = code;
  // ---- mobile PWA (pairs with the code, WebCrypto HMAC signing in the page)
  // --single-process sandbox Chromium cannot host a service worker in a non-default context: use a separate persistent browser
  const mctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(require('os').tmpdir(), 'aq-mob-')), { ...LAUNCH, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const mob = await mctx.newPage();
  watch(mob, 'mobile'); mob.setDefaultTimeout(10000);
  await mob.goto(BASE + '/mobile/');
  report.mobile_secure_context = await mob.evaluate(() => window.isSecureContext);
  report.sw_registered = await mob.evaluate(async () => !!(navigator.serviceWorker && await navigator.serviceWorker.getRegistration()));
  await mob.fill('#pair-code', code);
  await mob.fill('#pair-name', 'Smoke test phone');
  await mob.click('#pair-form button[type="submit"], #pair-form button');
  await mob.waitForSelector('#tabs', { state: 'visible', timeout: 10000 });
  await mob.waitForTimeout(2500);
  report.mobile_url = mob.url();
  report.sw_controlled = await mob.evaluate(async () => { await navigator.serviceWorker.ready; return !!(await navigator.serviceWorker.getRegistration()); });
  report.mobile_status = (await mob.locator('#status').innerText()).slice(0, 200);
  report.mobile_alerts = (await mob.locator('#alerts').innerText()).slice(0, 300);
  report.mobile_conn = await mob.locator('#conn').innerText().catch(() => '');
  await mob.screenshot({ path: `${OUT}/mobile-home.png`, fullPage: true });
  const mtabs = await mob.$$eval('#tabs [data-tab], #tabs button', (els) => els.map((e) => e.dataset.tab || e.textContent.trim()));
  report.mobile_tabs = mtabs;
  for (const b of await mob.$$('#tabs button')) { await b.click(); await mob.waitForTimeout(400); }
  await mob.screenshot({ path: `${OUT}/mobile-last-tab.png`, fullPage: true });
  // desktop sees the device
  await desk.click('[data-tab="gateway"]'); await desk.click('[data-tab="remote"]'); await desk.waitForTimeout(800);
  report.desktop_lists_device = (await desk.locator('#devices').innerText()).includes('Smoke test phone');
  // E-STOP from the phone (with confirm dialog), then desktop shows it, then operator clears
  mob.on('dialog', (d) => d.accept());
  await mob.click('#estop');
  await mob.waitForTimeout(400);
  if (await mob.locator('#confirm').isVisible().catch(() => false)) await mob.click('#confirm-ok');
  await mob.waitForTimeout(1500);
  const st = await desk.evaluate(async (t) => (await (await fetch('/api/state', { headers: { 'X-AQ-Token': t } })).json()).estop, TOKEN);
  report.estop_after_mobile = st;
  await desk.screenshot({ path: `${OUT}/desk-after-estop.png` });
  await desk.evaluate(async (t) => fetch('/api/browser/estop/clear', { method: 'POST', headers: { 'X-AQ-Token': t, 'Content-Type': 'application/json' }, body: '{}' }), TOKEN);
  report.problems = problems;
  report.screenshots = OUT;
  const failed = [];
  for (const [t, v] of Object.entries(report.tabs)) if (v.error) failed.push(`tab ${t}: ${v.error}`);
  for (const k of ['gw_history_has_test', 'mobile_secure_context', 'sw_controlled', 'desktop_lists_device', 'estop_after_mobile'])
    if (report[k] !== true) failed.push(`${k} = ${report[k]}`);
  if (report.mobile_conn !== 'connected') failed.push(`mobile_conn = ${report.mobile_conn}`);
  failed.push(...problems);
  report.result = failed.length ? 'FAIL' : 'PASS';
  report.failures = failed;
  console.log(JSON.stringify(report, null, 1));
  process.exitCode = failed.length ? 1 : 0;
  await mctx.close();
  await browser.close();
})().catch((e) => { console.error('SMOKE FAILED', e); console.log(JSON.stringify(problems, null, 1)); process.exit(1); });
