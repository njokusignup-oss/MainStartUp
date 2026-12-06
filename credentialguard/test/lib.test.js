'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const url = require('node:url');

const Sha = require('../lib/sha256.js');
const D = require('../lib/domain.js');
const FP = require('../lib/fingerprint.js');
const H = require('../lib/heuristics.js');
const P = require('../lib/policy.js');
const T = require('../lib/telemetry.js');

test('sha256 matches node:crypto', () => {
  const inputs = ['', 'a', 'abc', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(64), 'y'.repeat(1000), 'pässwörd🔒中文'];
  for (const s of inputs) assert.equal(Sha.sha256Hex(s), crypto.createHash('sha256').update(s, 'utf8').digest('hex'), s);
});

test('registrable domain (eTLD+1)', () => {
  const cases = {
    'login.microsoftonline.com': 'microsoftonline.com',
    'www.bbc.co.uk': 'bbc.co.uk',
    'evil.github.io': 'evil.github.io',
    'a.b.evil.web.app': 'evil.web.app',
    'bucket.s3.amazonaws.com': 'bucket.s3.amazonaws.com',
    'example.com': 'example.com',
    '203.0.113.9': '203.0.113.9',
    'Example.COM.': 'example.com'
  };
  for (const [h, want] of Object.entries(cases)) assert.equal(D.getRegistrableDomain(h), want, h);
});

test('allowlist matching', () => {
  assert.ok(D.hostMatches('login.acme.com', 'acme.com'));
  assert.ok(D.hostMatches('acme.com', '*.acme.com'));
  assert.ok(D.hostMatches('x.acme.com', 'https://acme.com/path'));
  assert.ok(!D.hostMatches('evilacme.com', 'acme.com'));
  assert.ok(!D.hostMatches('acme.com.evil.ru', 'acme.com'));
  assert.ok(!D.hostMatches('phish.web.app', 'web.app'), 'public suffix must not match subdomains');
  assert.ok(!D.hostMatches('anything.com', 'com'));
  assert.equal(D.normalizeDomainEntry('  HTTPS://Login.Example.com:8443/a?b '), 'login.example.com');
  assert.equal(D.normalizeDomainEntry('not a domain'), '');
});

test('punycode decode agrees with WHATWG', () => {
  for (const h of ['xn--pypal-4ve.com', 'xn--80ak6aa92e.com', 'xn--mnchen-3ya.de', 'xn--fiqs8s.cn', 'xn--e1afmkfd.xn--p1ai']) {
    assert.equal(D.toUnicodeHost(h), url.domainToUnicode(h), h);
  }
});

const level = (u, cfg, extra) => H.assess(Object.assign({ url: u }, extra || {}), cfg || {});
const codes = (r) => r.signals.map((s) => s.code);

test('phishing heuristics: true positives', () => {
  const cases = [
    ['https://login-micros0ft-auth.com/', 'LOOKALIKE_DOMAIN'],
    ['https://micosoft-online.com/', 'LOOKALIKE_DOMAIN'],
    ['https://xn--pypal-4ve.com/', 'PUNYCODE_HOMOGRAPH'],
    ['https://xn--80ak6aa92e.com/', 'PUNYCODE_HOMOGRAPH'],
    ['https://paypal.com.account-check.ru/', 'BRAND_IMPERSONATION'],
    ['https://okta-acme-sso.net/', 'BRAND_IMPERSONATION'],
    ['https://office365-login.herokuapp.com/', 'BRAND_IMPERSONATION'],
    ['http://203.0.113.5/', 'IP_ADDRESS_HOST'],
    ['https://[2001:db8::1]/', 'IP_ADDRESS_HOST'],
    ['file:///C:/Users/me/Downloads/invoice.html', 'LOCAL_FILE_PAGE'],
    ['blob:https://evil.example/1234', 'BLOB_OR_DATA_URL']
  ];
  for (const [u, code] of cases) {
    const r = level(u);
    assert.equal(r.level, 'high', `${u} -> ${r.level} ${codes(r)}`);
    assert.ok(codes(r).includes(code), `${u} missing ${code}: ${codes(r)}`);
  }
  assert.equal(level('https://login-micros0ft-auth.com/').brand.label, 'Microsoft 365');
});

test('phishing heuristics: legitimate sites are not flagged', () => {
  for (const u of [
    'https://login.microsoftonline.com/common/oauth2', 'https://accounts.google.com/signin', 'https://www.google.co.uk/',
    'https://www.paypal.com/signin', 'https://secure.chase.com/', 'https://acme.okta.com/', 'https://appleid.apple.com/',
    'https://www.amazon.co.jp/ap/signin', 'https://github.com/login', 'https://purchase-orders.com/', 'https://news.ycombinator.com/login',
    'https://pineapple-recipes.com/', 'https://example.com/', 'http://localhost:3000/login', 'https://xn--mnchen-3ya.de/'
  ]) {
    const r = level(u);
    assert.ok(H.SEVERITY_RANK[r.level] < H.SEVERITY_RANK.high, `${u} -> ${r.level} ${codes(r)}`);
  }
  assert.equal(level('https://xn--mnchen-3ya.de/').level, 'medium', 'benign IDN is only a caution');
});

test('trusted domains short-circuit heuristics', () => {
  const r = level('https://paypal-login.acme-internal.com/', { trustedDomains: ['acme-internal.com'] });
  assert.equal(r.level, 'none');
  assert.equal(r.trusted, true);
});

test('form action analysis', () => {
  assert.ok(codes(level('https://shop.example/', null, { formActions: ['https://api.telegram.org/bot1:x/sendMessage'] })).includes('EXFIL_FORM_ACTION'));
  assert.ok(codes(level('https://shop.example/', null, { formActions: ['https://discord.com/api/webhooks/1/abc'] })).includes('EXFIL_FORM_ACTION'));
  assert.ok(codes(level('https://shop.example/', null, { formActions: ['mailto:x@y.z'] })).includes('EXFIL_FORM_ACTION'));
  const ext = level('https://shop.example/', null, { formActions: ['https://collector.biz/p'] });
  assert.equal(ext.level, 'medium');
  assert.ok(codes(ext).includes('EXTERNAL_FORM_ACTION'));
  // Posting to an official IdP is fine.
  assert.equal(level('https://intranet.acme.com/', null, { formActions: ['https://login.microsoftonline.com/x'] }).level, 'none');
  assert.equal(level('https://shop.example/', null, { inlineScriptHit: true }).level, 'high');
  assert.ok(H.scriptTextLooksExfil('fetch("https://api.telegram.org/bot123:abc/sendMessage")'));
});

test('newly observed domain + external form action escalates to high', () => {
  const now = Date.now();
  const ctx = { formActions: ['https://collector.biz/p'], installedAt: now - 30 * 86400e3, firstSeenAt: now - 60e3, now };
  const r = level('https://shop.example/', null, ctx);
  assert.equal(r.level, 'high');
  assert.ok(codes(r).includes('NEW_DOMAIN'));
  // ...but not right after install, when every domain is "new"
  assert.equal(level('https://shop.example/', null, Object.assign({}, ctx, { installedAt: now - 3600e3 })).level, 'medium');
});

test('org brand keywords (business policy)', () => {
  const cfg = { protectedBrandKeywords: ['acmecorp'], approvedDomains: ['acmecorp.com', 'acmecorp.okta.com'], orgName: 'Acme Corp' };
  const r = level('https://acmecorp-payroll.com/', cfg);
  assert.equal(r.level, 'high');
  assert.equal(r.brand.label, 'Acme Corp');
  assert.equal(level('https://hr.acmecorp.com/', cfg).level, 'none');
});

test('fingerprints: match, length gate, salt isolation', () => {
  const salt = 'a'.repeat(32);
  const fp = FP.createFingerprint(salt, 'Correct-Horse-9');
  assert.match(fp.prefix, /^[0-9a-f]{4}$/);
  assert.equal(fp.length, 15);
  const idx = FP.buildIndex([Object.assign({ id: '1', homeDomain: 'mail.google.com' }, fp)]);
  assert.equal(FP.findMatch(idx, salt, 'Correct-Horse-9').id, '1');
  assert.equal(FP.findMatch(idx, salt, 'Correct-Horse-8'), null);
  assert.equal(FP.findMatch(idx, salt, 'short'), null);
  assert.equal(FP.findMatch(idx, 'b'.repeat(32), 'Correct-Horse-9'), null, 'different salt');
  assert.equal(FP.findMatch(idx, salt, 'Correct-Horse-9', () => false), null, 'filter excludes');
  assert.equal(FP.createFingerprint(salt, '••••••••'), null, 'JS-masked values are not secrets');
  // Prefix is the first 16 bits of SHA-256(salt \0 password)
  assert.equal(fp.prefix, crypto.createHash('sha256').update(salt + '\u0000' + 'Correct-Horse-9').digest('hex').slice(0, 4));
});

test('fingerprint false-positive rate is ~1/65536 per same-length candidate', () => {
  const salt = crypto.randomBytes(16).toString('hex');
  const idx = FP.buildIndex([Object.assign({ id: 'x', homeDomain: 'h' }, FP.createFingerprint(salt, 'Hunter2-Strong!'))]);
  let hits = 0;
  const N = 50000;
  for (let i = 0; i < N; i++) if (FP.findMatch(idx, salt, crypto.randomBytes(8).toString('base64').slice(0, 15).padEnd(15, 'x'))) hits++;
  assert.ok(hits <= 5, `unexpectedly many collisions: ${hits}`);
});

test('mode resolution from managed storage', () => {
  assert.equal(P.resolveMode(undefined).mode, 'consumer');
  assert.equal(P.resolveMode({}).mode, 'consumer');
  assert.equal(P.resolveMode({ orgId: 'org_1' }).mode, 'consumer', 'needs apiEndpoint too');
  assert.equal(P.resolveMode({ apiEndpoint: 'https://x' }).mode, 'consumer', 'needs orgId too');
  const r = P.resolveMode({
    orgId: 'org_12345', orgName: 'Acme', apiEndpoint: 'https://ingest.acme.com/v1/events', apiKey: 'k',
    approvedDomains: ['acme.okta.com', 'https://acme.sharepoint.com/', '*.acme.com', 'bad domain'], slackWebhookUrl: 'https://hooks.slack.com/services/x'
  });
  assert.equal(r.mode, 'business');
  assert.deepEqual(r.policy.approvedDomains, ['acme.okta.com', 'acme.sharepoint.com', 'acme.com']);
  assert.deepEqual(r.policy.protectedLoginDomains, r.policy.approvedDomains);
  assert.equal(r.policy.allowUserBypass, false, 'secure default');
  assert.equal(P.publicPolicy(r.policy).apiKey, undefined);
  assert.equal(P.publicPolicy(r.policy).slackWebhookUrl, undefined);
  const insecure = P.resolveMode({ orgId: 'o', apiEndpoint: 'http://ingest.acme.com' });
  assert.equal(insecure.mode, 'business');
  assert.equal(insecure.policy.apiEndpoint, '');
  assert.equal(insecure.errors.length, 1);
});

test('telemetry payload is privacy-preserving', () => {
  const evt = T.buildEvent({
    orgId: 'org_12345', userEmail: 'u@acme.com',
    url: 'https://user:pw@suspicious-login.example.com/auth?email=u@acme.com#token',
    reasons: ['CORPORATE_PASSWORD_REUSE', 'BRAND_IMPERSONATION', 'NOT_A_REAL_CODE'], userAction: 'BLOCKED_AND_EXITED', severity: 'critical'
  });
  assert.match(evt.eventId, /^[0-9a-f-]{36}$/);
  assert.equal(evt.flaggedUrl, 'https://suspicious-login.example.com/auth');
  assert.deepEqual(evt.triggerReason, ['CORPORATE_PASSWORD_REUSE', 'BRAND_IMPERSONATION']);
  assert.equal(evt.userAction, 'BLOCKED_AND_EXITED');
  assert.ok(!Number.isNaN(Date.parse(evt.timestamp)));
  const json = JSON.stringify(evt);
  assert.ok(!/pass|hash|prefix|salt|fingerprint/i.test(Object.keys(evt).join(',')), json);
  assert.throws(() => T.assertNoSecrets({ a: { passwordHash: 'x' } }), /forbidden/);
  assert.equal(T.sanitizeUrl('file:///Users/me/secret-name.html'), 'file:///[local-file]');
});
