'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createServer } = require('../admin/server/ingest-server.js');
const T = require('../lib/telemetry.js');

async function withServer(fn) {
  const server = createServer({ ingestKeys: 'org_12345:k1,org_9:k9', adminToken: 'adm', dataFile: null });
  await new Promise((r) => server.listen(0, r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await fn(base, server); } finally { server.close(); }
}
const post = (base, body, key) => fetch(`${base}/v1/events`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` }, body: JSON.stringify(body)
});
const evt = (o) => T.buildEvent(Object.assign({
  orgId: 'org_12345', userEmail: 'a@acme.com', url: 'https://login-micros0ft-auth.com/auth?x=1',
  reasons: ['CORPORATE_PASSWORD_REUSE', 'LOOKALIKE_DOMAIN'], userAction: 'BLOCKED', severity: 'critical', incidentId: 'inc-1'
}, o));

test('ingest accepts extension payloads and aggregates incidents', async () => {
  await withServer(async (base) => {
    assert.equal((await post(base, evt(), 'k1')).status, 202);
    const exit = evt({ userAction: 'BLOCKED_AND_EXITED' });
    assert.equal((await post(base, exit, 'k1')).status, 202);
    const dup = await post(base, exit, 'k1');
    assert.equal((await dup.json()).duplicate, true, 'idempotent on eventId');

    const auth = { headers: { Authorization: 'Bearer adm' } };
    const inc = await (await fetch(`${base}/v1/orgs/org_12345/incidents`, auth)).json();
    assert.equal(inc.total, 1);
    assert.equal(inc.incidents[0].finalAction, 'BLOCKED_AND_EXITED');
    assert.equal(inc.incidents[0].status, 'closed');
    assert.equal(inc.incidents[0].flaggedUrl, 'https://login-micros0ft-auth.com/auth');
    const stats = await (await fetch(`${base}/v1/orgs/org_12345/stats`, auth)).json();
    assert.equal(stats.credentialReuseBlocks, 1);
    assert.equal((await fetch(`${base}/v1/orgs/org_12345/stats`)).status, 401);
  });
});

test('ingest rejects bad keys, cross-tenant writes and secret-bearing payloads', async () => {
  await withServer(async (base) => {
    assert.equal((await post(base, evt(), 'wrong')).status, 401);
    assert.equal((await post(base, evt(), 'k9')).status, 403, 'key bound to another org');
    const leaked = Object.assign(evt(), { passwordHash: 'abcd' });
    const r = await post(base, leaked, 'k1');
    assert.equal(r.status, 422);
    assert.match(JSON.stringify(await r.json()), /forbidden field: passwordHash/);
    assert.equal((await post(base, Object.assign(evt(), { triggerReason: ['MADE_UP'] }), 'k1')).status, 422);
  });
});
