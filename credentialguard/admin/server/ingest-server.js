#!/usr/bin/env node
/*
 * CredentialGuard — reference telemetry ingest + admin read API.
 *
 * Dependency-free (Node >= 18). Intended as an executable specification of the
 * backend contract and for local testing — swap the JSONL store for the
 * Postgres schema in ../db/schema.sql in production.
 *
 *   INGEST_KEYS="org_12345:ingest-key-abc,org_999:other-key"  # write-only keys, bound to an org
 *   ADMIN_TOKEN="admin-secret"                                  # read API (dashboard)
 *   SLACK_FORWARD_URL=""                                        # optional server-side Slack fan-out
 *   PORT=8787 DATA_FILE=./events.jsonl node ingest-server.js
 *
 * Endpoints
 *   POST /v1/events                     ingest one event (Bearer <ingest key>)
 *   GET  /v1/orgs/:orgId/incidents      incidents with their latest user decision (Bearer <admin token>)
 *   GET  /v1/orgs/:orgId/stats          aggregates for dashboard tiles/charts
 *   GET  /healthz
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const SCHEMA = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'api', 'event.schema.json'), 'utf8'));
const MAX_BODY = 16 * 1024;
const FORBIDDEN_KEY_RE = /pass(word|wd)?|pwd|hash|fingerprint|prefix|salt|secret|credential|typed|keystroke/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// ---------------------------------------------------------------------------
// Validation (mirrors event.schema.json; kept explicit to stay dependency-free)
// ---------------------------------------------------------------------------
function validateEvent(evt) {
  const errors = [];
  if (!evt || typeof evt !== 'object' || Array.isArray(evt)) return ['body must be a JSON object'];
  const props = SCHEMA.properties;
  for (const k of Object.keys(evt)) {
    if (FORBIDDEN_KEY_RE.test(k)) errors.push(`forbidden field: ${k}`);
    else if (!(k in props)) errors.push(`unknown field: ${k}`);
  }
  for (const k of SCHEMA.required) if (!(k in evt)) errors.push(`missing field: ${k}`);
  if (errors.length) return errors;

  const str = (k, max) => { if (typeof evt[k] !== 'string' || evt[k].length > max) errors.push(`${k} must be a string <= ${max}`); };
  if (!UUID_RE.test(String(evt.eventId))) errors.push('eventId must be a UUID');
  if (Number.isNaN(Date.parse(evt.timestamp))) errors.push('timestamp must be ISO-8601');
  str('orgId', 128);
  str('userEmail', 320);
  str('flaggedUrl', 2048);
  const reasons = props.triggerReason.items.enum;
  if (!Array.isArray(evt.triggerReason) || !evt.triggerReason.length || evt.triggerReason.length > 20 ||
      !evt.triggerReason.every((r) => reasons.includes(r)) || new Set(evt.triggerReason).size !== evt.triggerReason.length) {
    errors.push('triggerReason must be a non-empty unique array of known reason codes');
  }
  if (!props.userAction.enum.includes(evt.userAction)) errors.push('userAction invalid');
  if ('severity' in evt && !props.severity.enum.includes(evt.severity)) errors.push('severity invalid');
  for (const k of ['incidentId', 'impersonatedBrand', 'deviceId', 'extensionVersion']) {
    if (k in evt && evt[k] !== null && (typeof evt[k] !== 'string' || evt[k].length > (props[k].maxLength || 64))) errors.push(`${k} invalid`);
  }
  if ('schemaVersion' in evt && evt.schemaVersion !== 1) errors.push('schemaVersion must be 1');
  try { if (evt.flaggedUrl) new URL(evt.flaggedUrl); } catch (_) { errors.push('flaggedUrl must be a URL'); }
  return errors;
}

// ---------------------------------------------------------------------------
// Store (append-only JSONL + in-memory index)
// ---------------------------------------------------------------------------
class Store {
  constructor(file) {
    this.file = file;
    this.events = [];
    this.ids = new Set();
    if (file && fs.existsSync(file)) {
      for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
        if (!line.trim()) continue;
        try { const e = JSON.parse(line); this.events.push(e); this.ids.add(e.eventId); } catch (_) { /* skip */ }
      }
    }
  }

  add(evt) {
    if (this.ids.has(evt.eventId)) return false; // idempotent retries
    const rec = Object.assign({}, evt, { receivedAt: new Date().toISOString() });
    this.events.push(rec);
    this.ids.add(evt.eventId);
    if (this.file) fs.appendFileSync(this.file, JSON.stringify(rec) + '\n');
    return true;
  }

  forOrg(orgId) { return this.events.filter((e) => e.orgId === orgId); }

  incidents(orgId) {
    const byId = new Map();
    for (const e of this.forOrg(orgId)) {
      const key = e.incidentId || e.eventId;
      const cur = byId.get(key) || { incidentId: key, events: [] };
      cur.events.push(e);
      byId.set(key, cur);
    }
    return [...byId.values()].map((inc) => {
      inc.events.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
      const first = inc.events[0];
      const last = inc.events[inc.events.length - 1];
      let host = '';
      try { host = new URL(first.flaggedUrl).host; } catch (_) { /* ignore */ }
      return {
        incidentId: inc.incidentId,
        openedAt: first.timestamp,
        userEmail: first.userEmail,
        flaggedUrl: first.flaggedUrl,
        flaggedHost: host,
        severity: first.severity || 'high',
        triggerReason: first.triggerReason,
        impersonatedBrand: first.impersonatedBrand || null,
        finalAction: last.userAction,
        status: last.userAction === 'BLOCKED' ? 'open' : last.userAction === 'USER_BYPASSED' ? 'needs_review' : 'closed',
        eventCount: inc.events.length
      };
    }).sort((a, b) => b.openedAt.localeCompare(a.openedAt));
  }

  stats(orgId) {
    const evts = this.forOrg(orgId);
    const count = (fn) => evts.reduce((m, e) => { for (const k of [].concat(fn(e))) if (k) m[k] = (m[k] || 0) + 1; return m; }, {});
    const blocks = evts.filter((e) => e.userAction === 'BLOCKED');
    const top = (obj, n) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n).map(([key, count]) => ({ key, count }));
    return {
      totalEvents: evts.length,
      blocks: blocks.length,
      credentialReuseBlocks: blocks.filter((e) => e.triggerReason.includes('CORPORATE_PASSWORD_REUSE')).length,
      userReports: evts.filter((e) => e.userAction === 'USER_REPORTED').length,
      bypasses: evts.filter((e) => e.userAction === 'USER_BYPASSED').length,
      byReason: count((e) => (e.userAction === 'BLOCKED' || e.userAction === 'USER_REPORTED' ? e.triggerReason : [])),
      byAction: count((e) => e.userAction),
      topDomains: top(count((e) => { try { return new URL(e.flaggedUrl).host; } catch (_) { return null; } }), 10),
      topUsers: top(count((e) => (e.userAction === 'BLOCKED' ? e.userEmail || '(unknown)' : null)), 10),
      activeDevices: new Set(evts.map((e) => e.deviceId).filter(Boolean)).size
    };
  }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------
function parseKeys(spec) {
  const map = new Map(); // sha256(key) -> orgId  (keys are never kept in plaintext)
  for (const pair of String(spec || '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const i = pair.indexOf(':');
    if (i > 0) map.set(sha256(pair.slice(i + 1)), pair.slice(0, i));
  }
  return map;
}
function sha256(s) { return crypto.createHash('sha256').update(s).digest('hex'); }
function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function send(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(data),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('payload too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function bearer(req) {
  const m = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  return m ? m[1].trim() : '';
}

function createServer(opts) {
  const keys = parseKeys(opts.ingestKeys);
  const store = new Store(opts.dataFile);
  const adminToken = opts.adminToken || '';
  const onEvent = opts.onEvent || (() => {});

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, { ok: true });

      if (req.method === 'POST' && url.pathname === '/v1/events') {
        const orgForKey = keys.get(sha256(bearer(req)));
        if (!orgForKey) return send(res, 401, { error: 'invalid ingest key' });
        if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'application/json required' });
        let evt;
        try { evt = JSON.parse(await readBody(req)); } catch (e) { return send(res, e.status || 400, { error: e.status ? e.message : 'invalid JSON' }); }
        const errors = validateEvent(evt);
        if (errors.length) return send(res, 422, { error: 'invalid event', details: errors });
        if (evt.orgId !== orgForKey) return send(res, 403, { error: 'key is not valid for this orgId' });
        const fresh = store.add(evt);
        if (fresh) onEvent(evt);
        return send(res, 202, { accepted: true, duplicate: !fresh });
      }

      const m = /^\/v1\/orgs\/([^/]+)\/(incidents|stats)$/.exec(url.pathname);
      if (req.method === 'GET' && m) {
        if (!adminToken || !safeEqual(bearer(req), adminToken)) return send(res, 401, { error: 'admin token required' });
        const orgId = decodeURIComponent(m[1]);
        if (m[2] === 'stats') return send(res, 200, store.stats(orgId));
        let list = store.incidents(orgId);
        const status = url.searchParams.get('status');
        if (status) list = list.filter((i) => i.status === status);
        const limit = Math.min(Number(url.searchParams.get('limit')) || 100, 1000);
        return send(res, 200, { incidents: list.slice(0, limit), total: list.length });
      }

      return send(res, 404, { error: 'not found' });
    } catch (e) {
      return send(res, 500, { error: 'internal error' });
    }
  });
  server.store = store;
  return server;
}

module.exports = { createServer, validateEvent, Store };

if (require.main === module) {
  const port = Number(process.env.PORT) || 8787;
  const slack = process.env.SLACK_FORWARD_URL;
  const server = createServer({
    ingestKeys: process.env.INGEST_KEYS || 'org_12345:dev-ingest-key',
    adminToken: process.env.ADMIN_TOKEN || '',
    dataFile: process.env.DATA_FILE || path.join(process.cwd(), 'events.jsonl'),
    onEvent: (evt) => {
      console.log(`[ingest] ${evt.timestamp} ${evt.orgId} ${evt.userAction} ${evt.triggerReason.join(',')} ${evt.flaggedUrl}`);
      if (slack && evt.userAction === 'BLOCKED' && evt.severity === 'critical') {
        fetch(slack, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: `CredentialGuard critical: ${evt.triggerReason.join(', ')} — ${evt.userEmail} on ${evt.flaggedUrl}` }) }).catch(() => {});
      }
    }
  });
  server.listen(port, () => console.log(`CredentialGuard ingest listening on http://localhost:${port}`));
}
