// End-to-end integration test: starts the API bridge on a spare port, drives
// all three demonstration scenarios through HTTP, and checks the answers.
//   node server/smoke-test.mjs
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const PORT = 18787;
const server = spawn(process.execPath, [join(here, 'index.mjs')], { env: { ...process.env, PORT: String(PORT) }, stdio: ['ignore', 'pipe', 'inherit'] });
await new Promise((res, rej) => {
  server.stdout.on('data', (d) => { if (String(d).includes('listening')) res(); });
  server.on('exit', (c) => rej(new Error(`server exited ${c}`)));
  setTimeout(() => rej(new Error('server did not start')), 10_000);
});

let passed = 0;
async function api(cmd, args = {}, expectOk = true) {
  const r = await fetch(`http://127.0.0.1:${PORT}/api/${cmd}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(args) });
  const body = await r.json();
  assert.equal(body.ok, expectOk, `${cmd}: ${body.error ?? 'unexpected success'}`);
  return expectOk ? body.result : body.error;
}
async function check(name, fn) {
  try { await fn(); passed++; console.log(`[ ok ] ${name}`); } catch (e) { console.log(`[FAIL] ${name}: ${e.message}`); process.exitCode = 1; }
}

await check('health and unknown commands', async () => {
  const h = await fetch(`http://127.0.0.1:${PORT}/api/health`).then((r) => r.json());
  assert.equal(h.ok, true);
  const r = await fetch(`http://127.0.0.1:${PORT}/api/rm-rf`, { method: 'POST' });
  assert.equal(r.status, 404);
  const bad = await fetch(`http://127.0.0.1:${PORT}/api/device`, { method: 'POST', body: '{not json' });
  assert.equal(bad.status, 400);
});

await check('scenario A: compromised workstation', async () => {
  await api('loadScenario', { id: 'A' });
  const inv = await api('investigate');
  assert.equal(inv.sources[0].id, 'WS-FIN-01');
  assert.ok(inv.metrics.reachable >= 20, 'large blast radius');
  assert.ok(inv.metrics.criticalExposed >= 5);
  assert.ok(inv.paths.some((p) => p.target === 'DC-01'), 'path to the domain controller');
  assert.ok(inv.avl.rotationCount >= 0 && inv.avl.size > 40);
  assert.equal(inv.queue[0].rank, 1);
  const again = await api('investigate');
  assert.deepEqual(again.paths.map((p) => p.cost), inv.paths.map((p) => p.cost), 'reproducible');
});

await check('scenario B: exposed database', async () => {
  await api('loadScenario', { id: 'B' });
  const r = await api('reachers', { target: 'DB-CUST-01' });
  assert.ok(r.count > 10);
  const portal = r.entryPoints.find((e) => e.id === 'WEB-PORTAL-01');
  assert.ok(portal && portal.hops === 1, 'customer portal reaches the database in one hop');
  const cmp = await api('comparePaths', { source: 'INTERNET', target: 'DB-CUST-01' });
  assert.equal(cmp.routes.length, 3);
  assert.ok(cmp.routes[1].probability >= cmp.routes[0].probability - 1e-9, 'Dijkstra route is at least as likely as BFS route');
});

await check('scenario C: security intervention reduces exposure', async () => {
  await api('loadScenario', { id: 'C' });
  await api('investigate');
  const before = (await api('simulator')).current;
  await api('intervene', { type: 'patch', vuln: 'CVE-2021-26855' });
  await api('intervene', { type: 'patch', vuln: 'CVE-2021-44228' });
  await api('intervene', { type: 'blockProtocol', fromSegment: 'CORP', toSegment: 'SRV', protocol: 'SMB' });
  await api('intervene', { type: 'isolate', device: 'JUMP-01' });
  const after = (await api('simulator')).current;
  assert.ok(after.pathsToCrownJewels < before.pathsToCrownJewels, `paths ${before.pathsToCrownJewels} -> ${after.pathsToCrownJewels}`);
  assert.ok(after.exposureIndex < before.exposureIndex, `exposure ${before.exposureIndex} -> ${after.exposureIndex}`);
  const rep = await api('report');
  assert.equal(rep.interventions.length, 4);
  for (let i = 0; i < 4; i++) await api('undo');
  const restored = (await api('simulator')).current;
  assert.deepEqual(restored, before, 'undo restores the original metrics');
  console.log(`       paths ${before.pathsToCrownJewels} -> ${after.pathsToCrownJewels}, exposure ${before.exposureIndex} -> ${after.exposureIndex}`);
});

await check('topology editing and validation errors', async () => {
  await api('loadScenario', { id: 'A' });
  await api('addDevice', { id: 'APP-CRM-01', ip: '10.20.0.70', segment: 'SRV' });
  const err = await api('addDevice', { id: 'APP-CRM-01' }, false);
  assert.match(err, /duplicate/);
  await api('addConnection', { from: 'APP-CRM-01', to: 'DB-CUST-01', protocol: 'SQL' });
  assert.equal((await api('lookup', { key: '10.20.0.70' })).found, true);
  await api('removeDevice', { id: 'APP-CRM-01' });
  assert.match(await api('device', { id: 'APP-CRM-01' }, false), /no device/);
  assert.match(await api('intervene', { type: 'teleport' }, false), /unknown intervention/);
});

await check('search, labs and benchmark', async () => {
  const s = await api('search', { prefix: 'db-' });
  assert.ok(s.results.length >= 2);
  assert.equal((await api('search', { prefix: 'zzzz' })).results.length, 0);
  assert.equal((await api('labAvl', { op: 'reset' })).valid, true);
  assert.equal((await api('labHash', { op: 'reset', capacity: 8 })).chain.collisions, 2);
  assert.ok((await api('benchmark', { n: 2000 })).results.length >= 9);
  assert.ok((await api('labMatrix')).floyd.rows.length > 0);
  assert.ok((await api('events')).events.length > 0);
});

server.kill();
console.log(`\n${passed} integration checks passed${process.exitCode ? ', some FAILED' : ''}`);
