import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { adminGet, asAdmin, cli, missing, post, removeTestRules, request, TEST_IP, testRules } from './helpers.mjs';

let id, key;
before(() => {
  const m = /^key (\d+) .*: (gw_\S+)$/m.exec(cli('key', 'add', 'e2e-key', '--role', 'viewer'));
  [, id, key] = m;
});
after(async () => { if (id) cli('key', 'revoke', id); await removeTestRules(); });

const rpc = (method, params, opts) => post('/mcp', { jsonrpc: '2.0', id: 1, method, params }, opts);

test('a viewer key reads but cannot write', async () => {
  const r = await request('/api/stats', { key });
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.json.hosts));
  assert.equal((await post('/api/ban', { kind: 'ip', value: TEST_IP, duration: '1h', note: 'e2e' }, { key })).status, 403);
  assert.deepEqual(await testRules(), []);
});

test('MCP works with the key and refuses a browser session', async t => {
  const why = await missing('/api/mcp/info');
  if (why) return t.skip(why);
  if (!(await adminGet('/api/mcp/info')).enabled) return t.skip('agent access is turned off in the settings');
  const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'e2e', version: '1' } }, { key });
  assert.equal(init.status, 200);
  assert.equal(init.json.result.serverInfo.name, 'serverperimeter');

  const { tools } = (await rpc('tools/list', {}, { key })).json.result;
  assert.ok(tools.some(x => x.name === 'get_status'));

  const call = (await rpc('tools/call', { name: 'get_status', arguments: { minutes: 5 } }, { key })).json.result;
  assert.equal(call.isError, false, call.content[0].text);
  assert.equal(call.structuredContent.window_minutes, 5);
  assert.equal(typeof call.structuredContent.traffic.requests, 'number');

  const cookie = await rpc('tools/list', {}, asAdmin);
  assert.equal(cookie.status, 403);
  assert.ok(cookie.json.error);
});

test('a revoked key stops working at once', async () => {
  assert.equal((await post('/api/keys', { op: 'revoke', id: +id }, asAdmin)).status, 200);
  assert.equal((await request('/api/stats', { key })).status, 401);
  if (!await missing('/api/mcp/info')) assert.equal((await rpc('tools/list', {}, { key })).status, 401);
});
