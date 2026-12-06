#!/usr/bin/env node
/*
 * End-to-end test: loads the unpacked extension into Chromium and drives real
 * pages served over HTTPS under fake hostnames (mapped to 127.0.0.1).
 *
 *   node test/e2e/run.js               # consumer-mode scenarios
 *   sudo node test/e2e/run.js --business
 *       # also business mode: writes a managed policy to
 *       # /etc/{chromium,opt/chrome,opt/chrome_for_testing}/policies/managed (Linux, root) and verifies
 *       # telemetry against the reference ingest server.
 *
 * Requires Playwright + Chromium. Screenshots go to $E2E_OUT (default: OS tmp dir).
 */
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const { execFileSync } = require('node:child_process');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const { createServer: createIngest } = require('../../admin/server/ingest-server.js');

const EXT = path.resolve(__dirname, '..', '..');
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-e2e-'));
const OUT = process.env.E2E_OUT || WORK;
const BUSINESS = process.argv.includes('--business');
const PASSWORD = 'Tr0ub4dor&3-horse';
const HOSTS = ['mail.home-example.com', 'shop.benign-store.com', 'login-micros0ft-auth.com',
  'paypal-secure.accounts-check.com', 'portal.okta-signin-help.net'];

// ---------------------------------------------------------------------------
// Test site
// ---------------------------------------------------------------------------
const PAGE_LOGGER = `<script>
  window.__seen = [];
  document.addEventListener('input', e => { if (e.target.value) window.__seen.push(e.target.value); }, true);
  document.addEventListener('keydown', e => { window.__keys = (window.__keys || '') + (e.key.length === 1 ? e.key : ''); }, true);
</script>`;

const PAGES = {
  '/login': `<!doctype html><title>Sign in</title>${PAGE_LOGGER}
    <form id="f" action="/session" method="post" onsubmit="event.preventDefault(); document.title='submitted'">
      <input id="user" name="username" autocomplete="username">
      <input id="pw" type="password" name="password" autocomplete="current-password">
      <button id="go">Sign in</button>
    </form>`,
  '/disguised': `<!doctype html><title>Portal</title>${PAGE_LOGGER}
    <input id="user" type="text" name="login">
    <input id="pw" type="text" name="field2" style="-webkit-text-security: disc">`,
  '/spa': `<!doctype html><title>App</title>${PAGE_LOGGER}
    <div id="mount"></div>
    <script>
      window.__inject = () => {
        const host = document.createElement('x-login');
        document.getElementById('mount').append(host);
        const root = host.attachShadow({ mode: 'closed' });
        root.innerHTML = '<input id="pw" type="password">';
        setTimeout(() => root.getElementById('pw').focus(), 50);
      };
    </script>`,
  '/frame-parent': `<!doctype html><title>News</title><p>Embedded:</p>
    <iframe id="ifr" src="https://login-micros0ft-auth.com:PORT/login" width="300" height="120"></iframe>`
};

function makeCert() {
  const key = path.join(WORK, 'key.pem'), cert = path.join(WORK, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '2',
    '-subj', '/CN=cg-e2e', '-addext', `subjectAltName=${HOSTS.map((h) => 'DNS:' + h).join(',')}`], { stdio: 'ignore' });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

async function startSite() {
  const server = https.createServer(makeCert(), (req, res) => {
    const p = new URL(req.url, 'https://x').pathname;
    const html = PAGES[p];
    res.writeHead(html ? 200 : 404, { 'Content-Type': 'text/html' });
    res.end((html || 'not found').replace(/PORT/g, server.address().port));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return server;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
async function launch(profile) {
  const ctx = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    headless: true,
    viewport: { width: 1100, height: 760 },
    deviceScaleFactor: Number(process.env.E2E_DSF) || 1,
    ignoreHTTPSErrors: true,
    args: [
      `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
      `--host-resolver-rules=${HOSTS.map((h) => `MAP ${h} 127.0.0.1`).join(',')}`,
      '--ignore-certificate-errors',
      '--no-proxy-server'
    ]
  });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 15000 });
  const extId = new URL(sw.url()).host;
  await sw.evaluate(async () => { for (let i = 0; i < 50 && !(await chrome.storage.local.get('cg_runtime')).cg_runtime; i++) await new Promise((r) => setTimeout(r, 100)); });
  return { ctx, sw, extId };
}

const storage = (sw, key) => sw.evaluate(async (k) => (await chrome.storage.local.get(k))[k], key);
const overlayCount = (page) => page.evaluate(() => [...document.documentElement.children].filter((e) => e.tagName.startsWith('CG-SHIELD-')).length);
async function waitFor(fn, ms = 5000, label = 'condition') {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timeout waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}
let step = 0;
async function shot(page, name) {
  await page.waitForTimeout(400); // let the overlay fade-in finish
  const file = path.join(OUT, `${String(++step).padStart(2, '0')}-${name}.png`);
  await page.screenshot({ path: file });
  return file;
}
function ok(msg) { console.log(`  ✓ ${msg}`); }

// ---------------------------------------------------------------------------
// Consumer scenarios
// ---------------------------------------------------------------------------
async function consumer(site) {
  console.log('Consumer mode');
  const port = site.address().port;
  const u = (host, p) => `https://${host}:${port}${p}`;
  const { ctx, sw, extId } = await launch(path.join(WORK, 'profile-consumer'));
  assert.equal((await storage(sw, 'cg_runtime')).mode, 'consumer');
  ok('no managed policy → Consumer Mode');

  // Welcome tab may have opened on install; use our own page.
  const page = await ctx.newPage();

  // 1. Configure a Home Domain through the popup UI.
  await page.goto(`chrome-extension://${extId}/popup.html`);
  await page.fill('#home-input', 'mail.home-example.com');
  await page.click('#home-form button');
  await waitFor(async () => (await storage(sw, 'cg_settings')).homeDomains.includes('mail.home-example.com'), 3000, 'home domain');
  ok('home domain added via popup');

  // 2. Sign in on the home domain → fingerprint learned.
  await page.goto(u('mail.home-example.com', '/login'));
  await page.fill('#user', 'me@home-example.com');
  await page.click('#pw');
  await page.keyboard.type(PASSWORD);
  await page.keyboard.press('Enter');
  const fps = await waitFor(async () => { const f = await storage(sw, 'cg_fingerprints'); return f && f.length ? f : null; }, 3000, 'fingerprint');
  assert.equal(fps.length, 1);
  assert.match(fps[0].prefix, /^[0-9a-f]{4}$/);
  assert.equal(fps[0].length, PASSWORD.length);
  assert.ok(!JSON.stringify(await sw.evaluate(() => chrome.storage.local.get(null))).includes(PASSWORD), 'plaintext never stored');
  assert.equal(await overlayCount(page), 0, 'no warning on home domain');
  ok('home-domain sign-in stored a 16-bit fingerprint (no plaintext)');

  // 3. Reuse on an unrelated, otherwise-benign site → critical block on the final keystroke.
  await page.goto(u('shop.benign-store.com', '/login'));
  await page.click('#pw');
  assert.equal(await overlayCount(page), 0, 'benign site: no phishing warning on focus');
  await page.keyboard.type(PASSWORD, { delay: 5 });
  await waitFor(() => overlayCount(page), 3000, 'reuse overlay');
  assert.equal(await page.inputValue('#pw'), '', 'field cleared');
  const seen = await page.evaluate(() => window.__seen);
  assert.ok(!seen.includes(PASSWORD), 'page never observed the complete password');
  ok(`password reuse blocked before completion (page saw at most ${Math.max(0, ...seen.map((s) => s.length))}/${PASSWORD.length} chars)`);
  console.log('    screenshot:', await shot(page, 'consumer-reuse-critical'));
  await page.keyboard.press('Enter'); // focus is on "Leave This Site Safely"
  await page.waitForURL(/safe\.html/, { timeout: 5000 });
  ok('"Leave This Site Safely" → safe page');
  console.log('    screenshot:', await shot(page, 'safe-page'));

  // 4. Lookalike phishing domain → high-risk block on focus, keystrokes suppressed.
  await page.goto(u('login-micros0ft-auth.com', '/login'));
  await page.click('#user');
  assert.equal(await overlayCount(page), 0, 'username field does not trigger');
  await page.click('#pw', { force: true });
  await waitFor(() => overlayCount(page), 3000, 'phishing overlay');
  await page.keyboard.type('secret');
  assert.equal(await page.inputValue('#pw'), '');
  assert.equal(await page.evaluate(() => window.__keys || ''), '', 'page received no keystrokes');
  ok('lookalike domain blocked on focus; no keystrokes reached the page');
  console.log('    screenshot:', await shot(page, 'consumer-phishing-high'));

  // 5. Disguised password field (type=text + -webkit-text-security).
  await page.goto(u('paypal-secure.accounts-check.com', '/disguised'));
  await page.click('#user');
  assert.equal(await overlayCount(page), 0);
  await page.click('#pw');
  await waitFor(() => overlayCount(page), 3000, 'disguised overlay');
  ok('disguised text-security field detected');

  // 6. Field injected later inside a *closed* shadow root (SPA modal).
  await page.goto(u('portal.okta-signin-help.net', '/spa'));
  assert.equal(await overlayCount(page), 0);
  await page.evaluate(() => window.__inject());
  await waitFor(() => overlayCount(page), 3000, 'shadow overlay');
  ok('password field in closed shadow root detected');

  // 7. Phishing login in a cross-origin iframe → warning rendered in the top frame.
  await page.goto(u('shop.benign-store.com', '/frame-parent'));
  const frame = await waitFor(() => page.frames().find((f) => f.url().includes('micros0ft')), 5000, 'iframe');
  await frame.waitForSelector('#pw');
  await frame.focus('#pw');
  await waitFor(() => overlayCount(page), 4000, 'top-frame overlay for iframe');
  ok('iframe phishing warning relayed to top frame');
  console.log('    screenshot:', await shot(page, 'consumer-iframe-relay'));

  // 8. "I Trust This Site" (two-step) → allowlisted, warning gone.
  await page.goto(u('login-micros0ft-auth.com', '/login'));
  await page.click('#pw', { force: true });
  await waitFor(() => overlayCount(page), 3000, 'overlay');
  await page.keyboard.press('Tab');   // → "I Trust This Site"
  await page.keyboard.press('Enter'); // arm
  await page.waitForTimeout(1000);
  await page.keyboard.press('Enter'); // confirm
  await waitFor(async () => (await storage(sw, 'cg_settings')).trustedDomains.includes('login-micros0ft-auth.com'), 3000, 'trusted');
  await waitFor(async () => (await overlayCount(page)) === 0, 3000, 'overlay closed');
  await page.click('#pw');
  await page.keyboard.type('abc');
  assert.equal(await page.inputValue('#pw'), 'abc');
  ok('trust flow allowlists domain and unblocks input');

  const stats = await storage(sw, 'cg_stats');
  assert.ok(stats.blocked >= 6, `blocked count ${stats.blocked}`);
  ok(`stats recorded ${stats.blocked} blocked attempts`);
  assert.equal(((await storage(sw, 'cg_telemetry_queue')) || []).length, 0, 'consumer mode queues no telemetry');
  ok('no telemetry in consumer mode');

  await page.goto(`chrome-extension://${extId}/popup.html`);
  await page.setViewportSize({ width: 380, height: 760 });
  await page.waitForSelector('#consumer-view:not([hidden])');
  assert.equal(await page.isVisible('#business-view'), false, 'business view hidden in consumer mode');
  console.log('    screenshot:', await shot(page, 'popup-consumer'));
  await ctx.close();
  return extId;
}

// ---------------------------------------------------------------------------
// Business scenarios (Linux managed policy files)
// ---------------------------------------------------------------------------
async function business(site, extId) {
  console.log('Business mode');
  const port = site.address().port;
  const u = (host, p) => `https://${host}:${port}${p}`;
  const ingest = createIngest({ ingestKeys: 'org_12345:test-ingest-key', adminToken: 'adm', dataFile: null });
  await new Promise((r) => ingest.listen(0, '127.0.0.1', r));
  // Chromium, Google Chrome and Chrome for Testing each read their own directory.
  const policyFiles = ['/etc/chromium/policies/managed', '/etc/opt/chrome/policies/managed', '/etc/opt/chrome_for_testing/policies/managed']
    .map((d) => path.join(d, 'credentialguard-e2e.json'));
  const policy = JSON.stringify({
    '3rdparty': { extensions: { [extId]: {
      orgId: 'org_12345', orgName: 'Acme Corp',
      apiEndpoint: `http://127.0.0.1:${ingest.address().port}/v1/events`, apiKey: 'test-ingest-key',
      approvedDomains: ['mail.home-example.com'], allowUserBypass: false
    } } }
  });
  for (const f of policyFiles) { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, policy); }
  try {
    const { ctx, sw } = await launch(path.join(WORK, 'profile-business'));
    const rt = await waitFor(async () => { const r = await storage(sw, 'cg_runtime'); return r && r.mode === 'business' ? r : null; }, 8000, 'business mode');
    assert.equal(rt.policy.orgName, 'Acme Corp');
    assert.equal(rt.policy.apiKey, undefined, 'api key not mirrored to local storage');
    ok('managed policy → Business Mode');

    const page = await ctx.newPage();
    await page.goto(`chrome-extension://${extId}/popup.html`);
    await page.setViewportSize({ width: 380, height: 640 });
    await page.waitForSelector('#business-view:not([hidden])');
    assert.equal(await page.textContent('#managed-badge'), 'Managed by Acme Corp');
    assert.equal(await page.isVisible('#consumer-view'), false, 'consumer controls hidden');
    assert.equal(await page.isVisible('#protection-toggle'), false);
    const r = await page.evaluate(() => new Promise((res) => chrome.runtime.sendMessage({ type: 'SET_PROTECTION', enabled: false }, res)));
    assert.equal(r.ok, false, 'settings locked');
    ok('popup shows managed badge; settings are locked');
    console.log('    screenshot:', await shot(page, 'popup-business'));

    await page.setViewportSize({ width: 1100, height: 760 });
    await page.goto(u('mail.home-example.com', '/login'));
    await page.click('#pw');
    await page.keyboard.type(PASSWORD);
    await page.keyboard.press('Enter');
    await waitFor(async () => ((await storage(sw, 'cg_fingerprints')) || []).length, 3000, 'corp fingerprint');
    ok('corporate password fingerprinted on approved SSO domain');

    await page.goto(u('shop.benign-store.com', '/login'));
    await page.click('#pw');
    await page.keyboard.type(PASSWORD, { delay: 5 });
    await waitFor(() => overlayCount(page), 3000, 'corporate reuse overlay');
    console.log('    screenshot:', await shot(page, 'business-corporate-reuse'));
    await page.keyboard.press('Enter'); // focus starts on "Leave This Site Safely" (the only button)
    await page.waitForURL(/safe\.html/, { timeout: 5000 });

    const events = await waitFor(() => (ingest.store.events.length >= 2 ? ingest.store.events : null), 8000, 'telemetry');
    const blocked = events.find((e) => e.userAction === 'BLOCKED');
    const exited = events.find((e) => e.userAction === 'BLOCKED_AND_EXITED');
    assert.ok(blocked && exited);
    assert.equal(blocked.orgId, 'org_12345');
    assert.ok(blocked.triggerReason.includes('CORPORATE_PASSWORD_REUSE'));
    assert.equal(blocked.incidentId, exited.incidentId);
    assert.equal(blocked.flaggedUrl, u('shop.benign-store.com', '/login'));
    assert.ok(!JSON.stringify(events).includes(PASSWORD));
    assert.ok(!Object.keys(blocked).some((k) => /hash|prefix|pass|salt/i.test(k)));
    ok('telemetry: BLOCKED + BLOCKED_AND_EXITED received, schema-valid, no secrets');
    console.log('    sample event:', JSON.stringify(blocked));
    await ctx.close();
  } finally {
    for (const f of policyFiles) fs.rmSync(f, { force: true });
    ingest.close();
  }
}

(async () => {
  const site = await startSite();
  let failed = false;
  try {
    const extId = await consumer(site);
    if (BUSINESS) await business(site, extId);
    console.log(`\nAll E2E scenarios passed. Artifacts: ${OUT}`);
  } catch (e) {
    failed = true;
    console.error('\nE2E FAILED:', e && e.stack || e);
  } finally {
    site.close();
  }
  process.exit(failed ? 1 : 0);
})();
