/*
 * CredentialGuard — service worker.
 *
 *   • Mode detection: Business Mode iff chrome.storage.managed has orgId + apiEndpoint.
 *   • Source of truth for settings, fingerprints, stats and incidents.
 *   • Validates every message by sender (content script vs. extension page).
 *   • Business Mode only: privacy-preserving telemetry + Slack alerts with a
 *     persistent retry queue. Consumer Mode never performs a network request.
 */
'use strict';

importScripts(
  'lib/domain.js', 'lib/brands.js', 'lib/heuristics.js', 'lib/sha256.js',
  'lib/fingerprint.js', 'lib/policy.js', 'lib/telemetry.js'
);

const D = self.CGDomain;
const H = self.CGHeuristics;
const FP = self.CGFingerprint;
const P = self.CGPolicy;
const T = self.CGTelemetry;

const K = {
  SETTINGS: 'cg_settings',
  SALT: 'cg_salt',
  FPS: 'cg_fingerprints',
  STATS: 'cg_stats',
  SEEN: 'cg_domain_seen',
  QUEUE: 'cg_telemetry_queue',
  REV: 'cg_config_rev',
  META: 'cg_meta',
  RUNTIME: 'cg_runtime',
  INCIDENTS: 'cg_incidents' // chrome.storage.session
};

const DEFAULT_SETTINGS = Object.freeze({ protectionEnabled: true, homeDomains: [], trustedDomains: [] });
const MAX_FINGERPRINTS = 64;
const MAX_SEEN_DOMAINS = 5000;
const MAX_QUEUE = 500;
const ALARMS = { POLICY: 'cg-policy-refresh', FLUSH: 'cg-telemetry-flush', MAINT: 'cg-maintenance' };
const EXT_ORIGIN = chrome.runtime.getURL('');

// ---------------------------------------------------------------------------
// Storage helpers
// ---------------------------------------------------------------------------
const local = chrome.storage.local;
const session = chrome.storage.session;

async function getLocal(keys) { return local.get(keys); }

async function bumpRev() { await local.set({ [K.REV]: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}` }); }

async function ensureInitialized() {
  const cur = await getLocal([K.SALT, K.META, K.SETTINGS, K.STATS]);
  const patch = {};
  if (!cur[K.SALT]) patch[K.SALT] = FP.generateSalt();
  if (!cur[K.META]) patch[K.META] = { installedAt: Date.now(), deviceId: T.uuidv4() };
  if (!cur[K.SETTINGS]) patch[K.SETTINGS] = { ...DEFAULT_SETTINGS };
  if (!cur[K.STATS]) patch[K.STATS] = { blocked: 0, bySeverity: {}, byReason: {}, since: Date.now(), lastBlockAt: null };
  if (Object.keys(patch).length) await local.set(patch);
}

async function getSettings() {
  const { [K.SETTINGS]: s } = await getLocal(K.SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(s || {}) };
}

async function saveSettings(s) {
  await local.set({ [K.SETTINGS]: s });
  await bumpRev();
}

// Serialise read-modify-write sequences on storage (service worker events interleave).
let lock = Promise.resolve();
function withLock(fn) {
  const run = lock.then(fn, fn);
  lock = run.catch(() => {});
  return run;
}

// ---------------------------------------------------------------------------
// Mode detection
// ---------------------------------------------------------------------------
let runtimeCache = null;

async function readManaged() {
  try {
    return (await chrome.storage.managed.get(null)) || {};
  } catch (e) {
    return {}; // no policy deployed / platform without managed storage
  }
}

async function refreshMode() {
  const resolved = P.resolveMode(await readManaged());
  const prev = runtimeCache;
  runtimeCache = resolved;
  await local.set({
    [K.RUNTIME]: { mode: resolved.mode, policy: P.publicPolicy(resolved.policy), errors: resolved.errors, resolvedAt: Date.now() }
  });
  if (!prev || JSON.stringify(prev) !== JSON.stringify(resolved)) await bumpRev();
  if (resolved.mode === P.MODES.CONSUMER) await local.set({ [K.QUEUE]: [] }); // never retain telemetry in consumer mode
  await updateActionUi();
  return resolved;
}

async function getRuntime() { return runtimeCache || refreshMode(); }
const isBusiness = (rt) => rt.mode === P.MODES.BUSINESS;

async function updateActionUi() {
  const rt = runtimeCache;
  if (!rt) return;
  const settings = await getSettings();
  if (isBusiness(rt)) {
    await chrome.action.setTitle({ title: `CredentialGuard — Managed by ${rt.policy.orgName}` });
    await chrome.action.setBadgeText({ text: '' });
  } else if (!settings.protectionEnabled) {
    await chrome.action.setTitle({ title: 'CredentialGuard — protection is OFF' });
    await chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
    await chrome.action.setBadgeText({ text: 'OFF' });
  } else {
    await chrome.action.setTitle({ title: 'CredentialGuard — protecting your passwords' });
    await chrome.action.setBadgeText({ text: '' });
  }
}

// ---------------------------------------------------------------------------
// Effective configuration
// ---------------------------------------------------------------------------
function fingerprintLabel(homeDomain, rt) {
  const label = H.labelForDomain(homeDomain, {});
  const isBrand = label !== D.getRegistrableDomain(homeDomain) && label !== homeDomain;
  if (isBrand) return label;
  return isBusiness(rt) ? rt.policy.orgName : homeDomain;
}

async function effectiveConfig() {
  const rt = await getRuntime();
  const settings = await getSettings();
  const data = await getLocal([K.SALT, K.FPS, K.META]);
  const fps = data[K.FPS] || [];

  let homeDomains, trustedDomains, approvedDomains = [], protectionEnabled, allowUserBypass;
  if (isBusiness(rt)) {
    const p = rt.policy;
    approvedDomains = p.approvedDomains;
    homeDomains = p.protectedLoginDomains;
    allowUserBypass = p.allowUserBypass;
    trustedDomains = D.uniqueDomains([...approvedDomains, ...homeDomains, ...(allowUserBypass ? settings.trustedDomains : [])]);
    protectionEnabled = true; // cannot be disabled by the user
  } else {
    homeDomains = D.uniqueDomains(settings.homeDomains);
    allowUserBypass = true;
    trustedDomains = D.uniqueDomains([...homeDomains, ...settings.trustedDomains]);
    protectionEnabled = !!settings.protectionEnabled;
  }

  return {
    rt,
    settings,
    config: {
      mode: rt.mode,
      orgName: isBusiness(rt) ? rt.policy.orgName : null,
      protectionEnabled,
      allowUserBypass,
      homeDomains,
      trustedDomains,
      approvedDomains,
      protectedBrandKeywords: isBusiness(rt) ? rt.policy.protectedBrandKeywords : [],
      salt: data[K.SALT],
      installedAt: (data[K.META] || {}).installedAt || Date.now(),
      fingerprints: fps.map((f) => ({
        id: f.id, prefix: f.prefix, length: f.length, homeDomain: f.homeDomain, label: f.label,
        corporate: isBusiness(rt) && !!D.matchesAny(f.homeDomain, homeDomains)
      }))
    }
  };
}

// ---------------------------------------------------------------------------
// Sender validation
// ---------------------------------------------------------------------------
function isOwn(sender) { return sender && sender.id === chrome.runtime.id; }
function isExtensionPage(sender) { return isOwn(sender) && typeof sender.url === 'string' && sender.url.startsWith(EXT_ORIGIN); }
function isContentScript(sender) { return isOwn(sender) && !!sender.tab && typeof sender.url === 'string' && !sender.url.startsWith(EXT_ORIGIN); }

function senderHost(sender) {
  try {
    let u = new URL(sender.url);
    if (u.protocol === 'blob:') u = new URL(u.pathname);
    if (u.protocol === 'about:' && sender.origin && sender.origin !== 'null') u = new URL(sender.origin);
    return D.normalizeHost(u.hostname);
  } catch (_) { return ''; }
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------
async function getIncidents() {
  const { [K.INCIDENTS]: m } = await session.get(K.INCIDENTS);
  return m || {};
}
async function putIncident(id, inc) {
  return withLock(async () => {
    const m = await getIncidents();
    if (inc) m[id] = inc; else delete m[id];
    await session.set({ [K.INCIDENTS]: m });
  });
}

async function bumpStats(severity, reasons) {
  return withLock(async () => {
    const { [K.STATS]: s0 } = await getLocal(K.STATS);
    const s = s0 || { blocked: 0, bySeverity: {}, byReason: {}, since: Date.now() };
    s.blocked += 1;
    s.bySeverity[severity] = (s.bySeverity[severity] || 0) + 1;
    for (const r of reasons) s.byReason[r] = (s.byReason[r] || 0) + 1;
    s.lastBlockAt = Date.now();
    await local.set({ [K.STATS]: s });
  });
}

async function onIncidentOpened(msg, sender) {
  const severity = ['critical', 'high', 'medium'].includes(msg.severity) ? msg.severity : 'high';
  const reasons = (Array.isArray(msg.reasons) ? msg.reasons : []).filter((r) => T.TRIGGER_REASONS.has(r)).slice(0, 20);
  const incidentId = T.uuidv4();
  const host = senderHost(sender);
  const inc = {
    tabId: sender.tab.id, frameId: sender.frameId || 0, url: sender.url, host, severity, reasons,
    kind: msg.kind === 'reuse' ? 'reuse' : 'phishing', brand: typeof msg.brand === 'string' ? msg.brand : null,
    createdAt: Date.now()
  };
  await putIncident(incidentId, inc);
  await bumpStats(severity, reasons);
  chrome.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: severity === 'medium' ? '#a16207' : '#b91c1c' });
  chrome.action.setBadgeText({ tabId: sender.tab.id, text: '!' });

  if (severity !== 'medium') await report(inc, incidentId, 'BLOCKED', { slack: true });
  return { incidentId };
}

async function onIncidentAction(msg, sender) {
  const incidents = await getIncidents();
  const inc = incidents[msg.incidentId];
  if (!inc || inc.tabId !== sender.tab.id) return { ok: false, error: 'unknown incident' };
  const rt = await getRuntime();

  switch (msg.action) {
    case 'EXIT': {
      await putIncident(msg.incidentId, null);
      await report(inc, msg.incidentId, 'BLOCKED_AND_EXITED');
      const safe = (isBusiness(rt) && rt.policy.safeRedirectUrl) ||
        `${chrome.runtime.getURL('safe.html')}?d=${encodeURIComponent(inc.host)}&r=${encodeURIComponent(inc.reasons.join(','))}`;
      await chrome.tabs.update(inc.tabId, { url: safe });
      return { ok: true };
    }
    case 'TRUST': {
      if (isBusiness(rt) && !rt.policy.allowUserBypass) return { ok: false, error: 'bypass disabled by policy' };
      const domain = D.getRegistrableDomain(inc.host);
      if (!domain) return { ok: false, error: 'no domain' };
      await withLock(async () => {
        const s = await getSettings();
        s.trustedDomains = D.uniqueDomains([...s.trustedDomains, domain]);
        await saveSettings(s);
      });
      await putIncident(msg.incidentId, null);
      if (inc.severity !== 'medium') await report(inc, msg.incidentId, 'USER_BYPASSED');
      broadcastResolved(inc.tabId, msg.incidentId, 'TRUST');
      return { ok: true };
    }
    case 'CONTINUE': {
      if (inc.severity !== 'medium') return { ok: false, error: 'continue not allowed for this severity' };
      await putIncident(msg.incidentId, null);
      broadcastResolved(inc.tabId, msg.incidentId, 'CONTINUE');
      return { ok: true };
    }
    default:
      return { ok: false, error: 'bad action' };
  }
}

function broadcastResolved(tabId, incidentId, action) {
  chrome.tabs.sendMessage(tabId, { type: 'INCIDENT_RESOLVED', incidentId, action }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
}

async function onRelayOverlay(msg, sender) {
  const incidents = await getIncidents();
  const inc = incidents[msg.incidentId];
  if (!inc || inc.tabId !== sender.tab.id || !msg.model || typeof msg.model !== 'object') return { shown: false };
  try {
    const r = await chrome.tabs.sendMessage(sender.tab.id, { type: 'SHOW_OVERLAY', incidentId: msg.incidentId, model: msg.model }, { frameId: 0 });
    return { shown: !!(r && r.shown) };
  } catch (_) {
    return { shown: false };
  }
}

// ---------------------------------------------------------------------------
// Fingerprints & domain history
// ---------------------------------------------------------------------------
async function onRecordFingerprint(msg, sender) {
  const { config, rt } = await effectiveConfig();
  if (!config.protectionEnabled) return { ok: false };
  const host = senderHost(sender);
  const home = D.matchesAny(host, config.homeDomains);
  if (!home) return { ok: false, error: 'not a home domain' };
  if (typeof msg.prefix !== 'string' || !/^[0-9a-f]{4}$/.test(msg.prefix)) return { ok: false };
  if (!Number.isInteger(msg.length) || msg.length < FP.MIN_PASSWORD_LENGTH || msg.length > 256) return { ok: false };

  return withLock(async () => {
    const { [K.FPS]: list0 } = await getLocal(K.FPS);
    const list = list0 || [];
    if (list.some((f) => f.prefix === msg.prefix && f.length === msg.length && f.homeDomain === home)) return { ok: true, dup: true };
    list.push({ id: T.uuidv4(), prefix: msg.prefix, length: msg.length, homeDomain: home, label: fingerprintLabel(home, rt), createdAt: Date.now() });
    while (list.length > MAX_FINGERPRINTS) list.shift();
    await local.set({ [K.FPS]: list });
    await bumpRev();
    return { ok: true };
  });
}

async function onNoteDomain(sender) {
  const reg = D.getRegistrableDomain(senderHost(sender));
  if (!reg) return {};
  return withLock(async () => {
    const { [K.SEEN]: seen0 } = await getLocal(K.SEEN);
    const seen = seen0 || {};
    if (!seen[reg]) {
      seen[reg] = Date.now();
      await local.set({ [K.SEEN]: seen });
    }
    return { firstSeenAt: seen[reg] };
  });
}

// ---------------------------------------------------------------------------
// Telemetry (Business Mode only)
// ---------------------------------------------------------------------------
async function userEmail() {
  try {
    if (!chrome.identity || !chrome.identity.getProfileUserInfo) return '';
    const info = await chrome.identity.getProfileUserInfo({ accountStatus: 'ANY' });
    return (info && info.email) || '';
  } catch (_) { return ''; }
}

async function report(inc, incidentId, userAction, opts) {
  const rt = await getRuntime();
  if (!isBusiness(rt) || !rt.policy.apiEndpoint) return; // hard guard: consumer mode never sends
  const meta = (await getLocal(K.META))[K.META] || {};
  let evt;
  try {
    evt = T.buildEvent({
      orgId: rt.policy.orgId,
      userEmail: rt.policy.reportUserEmail ? await userEmail() : '',
      url: inc.url,
      reasons: inc.reasons,
      userAction,
      severity: inc.severity,
      incidentId,
      brand: inc.brand,
      deviceId: meta.deviceId,
      extensionVersion: chrome.runtime.getManifest().version,
      includeFullUrl: rt.policy.includeFullUrl
    });
  } catch (e) {
    console.error('[CredentialGuard] telemetry payload rejected:', e.message);
    return;
  }
  await enqueue(evt);
  if (opts && opts.slack && rt.policy.slackWebhookUrl) postSlack(evt, rt).catch(() => {});
}

async function enqueue(evt) {
  await withLock(async () => {
    const { [K.QUEUE]: q0 } = await getLocal(K.QUEUE);
    const q = q0 || [];
    q.push({ evt, attempts: 0, nextAt: 0 });
    while (q.length > MAX_QUEUE) q.shift();
    await local.set({ [K.QUEUE]: q });
  });
  flushQueue();
}

async function postJson(url, body, headers, timeoutMs) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs || 10000);
  try {
    return await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(headers || {}) },
      body: JSON.stringify(body),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: ctl.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

let flushing = false;
async function flushQueue() {
  if (flushing) return;
  flushing = true;
  try {
    const rt = await getRuntime();
    if (!isBusiness(rt) || !rt.policy.apiEndpoint) return;
    const { [K.QUEUE]: q0 } = await getLocal(K.QUEUE);
    const pending = q0 || [];
    if (!pending.length) return;

    const now = Date.now();
    const done = new Set();
    const updated = new Map();
    for (const item of pending) {
      if (item.nextAt > now) continue;
      let status = 0;
      try {
        const res = await postJson(rt.policy.apiEndpoint, item.evt, {
          Authorization: `Bearer ${rt.policy.apiKey}`,
          'X-CredentialGuard-Org': rt.policy.orgId,
          'X-CredentialGuard-Version': chrome.runtime.getManifest().version
        });
        status = res.status;
      } catch (_) { status = 0; }
      const id = item.evt.eventId;
      const permanentFailure = status >= 400 && status < 500 && status !== 408 && status !== 429;
      if ((status >= 200 && status < 300) || permanentFailure || item.attempts >= 15) {
        done.add(id);
        if (permanentFailure) console.warn('[CredentialGuard] telemetry rejected by server:', status);
      } else {
        const attempts = item.attempts + 1;
        updated.set(id, { attempts, nextAt: Date.now() + Math.min(30e3 * 2 ** attempts, 6 * 3600e3) });
      }
    }

    await withLock(async () => {
      const { [K.QUEUE]: cur } = await getLocal(K.QUEUE);
      const next = (cur || []).filter((i) => !done.has(i.evt.eventId))
        .map((i) => (updated.has(i.evt.eventId) ? { ...i, ...updated.get(i.evt.eventId) } : i));
      await local.set({ [K.QUEUE]: next });
    });
  } finally {
    flushing = false;
  }
}

async function postSlack(evt, rt) {
  const res = await postJson(rt.policy.slackWebhookUrl, T.slackMessage(evt, rt.policy.orgName), {}, 8000);
  if (!res.ok) console.warn('[CredentialGuard] Slack webhook returned', res.status);
}

// ---------------------------------------------------------------------------
// Popup API
// ---------------------------------------------------------------------------
async function activeTabInfo(config) {
  try {
    const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (!tab || !tab.url) return null;
    const u = new URL(tab.url);
    if (!/^(https?|file):$/.test(u.protocol)) return { url: tab.url, host: '', supported: false };
    const host = D.normalizeHost(u.hostname);
    return {
      tabId: tab.id, url: tab.url, host, supported: true,
      registrableDomain: D.getRegistrableDomain(host),
      isHome: !!D.matchesAny(host, config.homeDomains),
      isTrusted: !!D.matchesAny(host, config.trustedDomains),
      isApproved: !!D.matchesAny(host, config.approvedDomains)
    };
  } catch (_) { return null; }
}

async function popupState() {
  const { config, rt, settings } = await effectiveConfig();
  const { [K.STATS]: stats, [K.QUEUE]: queue } = await getLocal([K.STATS, K.QUEUE]);
  return {
    mode: rt.mode,
    policy: P.publicPolicy(rt.policy),
    policyErrors: rt.errors,
    protectionEnabled: config.protectionEnabled,
    homeDomains: config.homeDomains,
    userTrustedDomains: settings.trustedDomains,
    approvedDomains: config.approvedDomains,
    allowUserBypass: config.allowUserBypass,
    // Never send prefixes to the UI: id/domain/label/date are enough to manage them.
    fingerprints: config.fingerprints.map((f) => ({ id: f.id, homeDomain: f.homeDomain, label: f.label, corporate: f.corporate })),
    fingerprintDates: Object.fromEntries(((await getLocal(K.FPS))[K.FPS] || []).map((f) => [f.id, f.createdAt])),
    stats: stats || { blocked: 0 },
    pendingTelemetry: (queue || []).length,
    activeTab: await activeTabInfo(config)
  };
}

async function onPopupMessage(msg) {
  const rt = await getRuntime();
  const business = isBusiness(rt);
  const consumerOnly = () => { if (business) throw new Error('This setting is managed by your organization.'); };
  const domainArg = () => {
    const d = D.normalizeDomainEntry(msg.domain);
    if (!d) throw new Error('Enter a valid domain, e.g. example.com');
    return d;
  };

  switch (msg.type) {
    case 'GET_POPUP_STATE':
      return popupState();
    case 'SET_PROTECTION': {
      consumerOnly();
      await withLock(async () => { const s = await getSettings(); s.protectionEnabled = !!msg.enabled; await saveSettings(s); });
      await updateActionUi();
      return { ok: true };
    }
    case 'ADD_HOME_DOMAIN':
    case 'REMOVE_HOME_DOMAIN': {
      consumerOnly();
      const d = domainArg();
      await withLock(async () => {
        const s = await getSettings();
        if (msg.type === 'ADD_HOME_DOMAIN') s.homeDomains = D.uniqueDomains([...s.homeDomains, d]);
        else {
          s.homeDomains = s.homeDomains.filter((x) => x !== d);
          // Forget fingerprints learned on that home domain.
          const { [K.FPS]: fps } = await getLocal(K.FPS);
          await local.set({ [K.FPS]: (fps || []).filter((f) => f.homeDomain !== d) });
        }
        await saveSettings(s);
      });
      return { ok: true };
    }
    case 'ADD_TRUSTED':
    case 'REMOVE_TRUSTED': {
      if (business && !(msg.type === 'REMOVE_TRUSTED' && rt.policy.allowUserBypass)) consumerOnly();
      const d = domainArg();
      await withLock(async () => {
        const s = await getSettings();
        s.trustedDomains = msg.type === 'ADD_TRUSTED'
          ? D.uniqueDomains([...s.trustedDomains, d])
          : s.trustedDomains.filter((x) => x !== d);
        await saveSettings(s);
      });
      return { ok: true };
    }
    case 'REMOVE_FINGERPRINT':
    case 'CLEAR_FINGERPRINTS': {
      consumerOnly();
      await withLock(async () => {
        const { [K.FPS]: fps } = await getLocal(K.FPS);
        const next = msg.type === 'CLEAR_FINGERPRINTS' ? [] : (fps || []).filter((f) => f.id !== msg.id);
        await local.set({ [K.FPS]: next });
        await bumpRev();
      });
      return { ok: true };
    }
    case 'RESET_STATS': {
      consumerOnly();
      await local.set({ [K.STATS]: { blocked: 0, bySeverity: {}, byReason: {}, since: Date.now(), lastBlockAt: null } });
      return { ok: true };
    }
    case 'REPORT_PAGE': {
      if (!business) throw new Error('Reporting is available in managed (Business) mode.');
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (!tab || !/^(https?|file|blob):/.test(tab.url || '')) throw new Error('This page cannot be reported.');
      const inc = { url: tab.url, reasons: ['USER_REPORTED'], severity: 'medium', brand: null };
      await report(inc, null, 'USER_REPORTED', { slack: true });
      return { ok: true };
    }
    default:
      throw new Error('Unknown request');
  }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
let overlayCss = null;
async function getOverlayCss() {
  if (!overlayCss) overlayCss = await (await fetch(chrome.runtime.getURL('overlay.css'))).text();
  return overlayCss;
}

async function route(msg, sender) {
  if (!msg || typeof msg.type !== 'string' || !isOwn(sender)) return { ok: false, error: 'rejected' };

  if (isExtensionPage(sender)) {
    if (msg.type === 'CLOSE_SELF' && sender.tab) { await chrome.tabs.remove(sender.tab.id); return { ok: true }; }
    return onPopupMessage(msg);
  }
  if (!isContentScript(sender)) return { ok: false, error: 'rejected' };

  switch (msg.type) {
    case 'GET_CONFIG': { const { config } = await effectiveConfig(); return { ok: true, config }; }
    case 'GET_OVERLAY_CSS': return { css: await getOverlayCss() };
    case 'NOTE_DOMAIN': return onNoteDomain(sender);
    case 'RECORD_FINGERPRINT': return onRecordFingerprint(msg, sender);
    case 'INCIDENT_OPENED': return onIncidentOpened(msg, sender);
    case 'INCIDENT_ACTION': return onIncidentAction(msg, sender);
    case 'RELAY_OVERLAY': return onRelayOverlay(msg, sender);
    default: return { ok: false, error: 'unknown message' };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  route(msg, sender).then(sendResponse, (err) => sendResponse({ ok: false, error: err && err.message ? err.message : String(err) }));
  return true; // async response
});

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------
async function boot() {
  await ensureInitialized();
  await refreshMode();
  chrome.alarms.create(ALARMS.POLICY, { periodInMinutes: 30 });
  chrome.alarms.create(ALARMS.FLUSH, { periodInMinutes: 5 });
  chrome.alarms.create(ALARMS.MAINT, { periodInMinutes: 24 * 60 });
}

chrome.runtime.onInstalled.addListener((details) => {
  boot().then(() => {
    if (details.reason === 'install' && runtimeCache && !isBusiness(runtimeCache)) {
      chrome.tabs.create({ url: chrome.runtime.getURL('popup.html?welcome=1') }).catch(() => {});
    }
  });
});
chrome.runtime.onStartup.addListener(() => { boot(); });

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'managed') refreshMode();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === ALARMS.POLICY) await refreshMode();
  else if (alarm.name === ALARMS.FLUSH) await flushQueue();
  else if (alarm.name === ALARMS.MAINT) await maintenance();
});

async function maintenance() {
  await withLock(async () => {
    const { [K.SEEN]: seen0 } = await getLocal(K.SEEN);
    const cutoff = Date.now() - 180 * 86400e3;
    let entries = Object.entries(seen0 || {}).filter(([, ts]) => ts > cutoff);
    if (entries.length > MAX_SEEN_DOMAINS) entries = entries.sort((a, b) => b[1] - a[1]).slice(0, MAX_SEEN_DOMAINS);
    await local.set({ [K.SEEN]: Object.fromEntries(entries) });
  });
  const m = await getIncidents();
  const stale = Date.now() - 6 * 3600e3;
  for (const [id, inc] of Object.entries(m)) if (inc.createdAt < stale) await putIncident(id, null);
}

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const m = await getIncidents();
  for (const [id, inc] of Object.entries(m)) if (inc.tabId === tabId) await putIncident(id, null);
});

chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.url) chrome.action.setBadgeText({ tabId, text: '' }).catch(() => {});
});

// Service worker woke up for an event without onStartup (e.g. after idle):
// make sure state exists and pending telemetry is retried.
ensureInitialized().then(() => getRuntime()).then(() => flushQueue()).catch(() => {});
