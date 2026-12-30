import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  adminGet, asAdmin, BASE, createUser, launch, login, missing, openPage, post, removeTestRules, request, settled, TEST_IP, testRules, visible, wsStatus,
} from './helpers.mjs';

// Bodies the endpoints reject on their own: if a role check were missing, the answer would be 400 and nothing would change.
const NO_USER_OP = { op: 'e2e-none' }, NO_MODE = { mode: 'e2e-none' };
const banTestIp = opts => post('/api/ban', { kind: 'ip', value: TEST_IP, duration: '1h', note: 'e2e' }, opts);

let chrome;
before(async () => { chrome = await launch(); });
after(async () => { await chrome?.close(); });

describe('viewer', () => {
  let user, session;
  before(async () => { user = await createUser('viewer', 'viewer'); session = await login(user.name, user.password); });
  after(async () => { await user?.remove(); await removeTestRules(); });

  test('cannot add a rule or change settings', async () => {
    assert.equal((await banTestIp({ session })).status, 403);
    assert.deepEqual(await testRules(), []);
    assert.equal((await post('/api/users', NO_USER_OP, { session })).status, 403);
    assert.equal((await post('/api/mode', NO_MODE, { session })).status, 403);
    assert.equal((await request('/api/users', { session })).status, 403);
  });

  test('does not see the quick ban control', async () => {
    const own = await openPage(chrome.browser, { session, user: user.name });
    await own.page.goto(BASE + '/#genel');
    await settled(own.page, '#tab-genel');
    assert.equal(await visible(own.page, '#qb-pop'), false);
    assert.deepEqual(own.take(), []);
    await own.close();
  });
});

describe('operator', () => {
  let user, session;
  before(async () => { user = await createUser('operator', 'operator'); session = await login(user.name, user.password); });
  after(async () => { await removeTestRules(); await user?.remove(); });

  test('cannot manage users or the global mode', async () => {
    assert.equal((await post('/api/users', NO_USER_OP, { session })).status, 403);
    assert.equal((await request('/api/users', { session })).status, 403);
    assert.equal((await post('/api/mode', NO_MODE, { session })).status, 403);
  });

  test('blocks the documentation address with quick ban and undoes it', async () => {
    assert.deepEqual(await testRules(), []);
    const { page, close } = await openPage(chrome.browser, { session, user: user.name });
    await page.goto(BASE + '/#kurallar');
    await settled(page, '#tab-kurallar');
    await page.click('#qb-pop summary');
    await page.type('#qb-in', TEST_IP);
    await page.select('#qb-dur', '1h');
    await page.click('#qb button[type="submit"]');
    await page.waitForSelector('#modal .dlg [data-ok]', { visible: true });
    assert.equal(await page.$eval('#modal .dlg-target code', e => e.textContent), TEST_IP);
    assert.equal(await page.$eval('#modal [data-f="dur"]', e => e.value), '1h');
    assert.equal(await page.$eval('#modal [data-f="cf"]', e => e.checked), false, 'nothing is sent to Cloudflare');
    const [res] = await Promise.all([page.waitForResponse(r => r.url().endsWith('/api/ban')), page.click('#modal [data-ok]')]);
    assert.equal(res.status(), 200);

    const rules = (await request('/api/bans', { session })).json.filter(r => r.value === TEST_IP);
    assert.equal(rules.length, 1);
    const [rule] = rules;
    assert.equal(rule.kind, 'ip');
    assert.equal(rule.action, 'deny');
    assert.equal(rule.created_by, user.name);
    assert.ok(Math.abs(rule.expires - rule.created - 3600) < 5, 'expires after one hour');
    await close();

    const audit = (await request('/api/audit?by=people&limit=50&actor=' + user.name, { session })).json.items;
    const entry = audit.find(a => a.action === 'add' && a.payload.id === rule.id);
    assert.ok(entry?.can_undo, 'the audit log offers to undo it');
    assert.equal((await post(`/api/audit/${entry.id}/undo`, {}, { session })).status, 200);
    assert.deepEqual(await testRules(), []);
  });
});

describe('user limited to one site', () => {
  const bare = h => h.replace(/^www\./, '');
  let user, session, host;
  before(async () => {
    host = bare((await adminGet('/api/stats?m=60')).hosts.find(h => /^[a-z0-9.-]+\.[a-z]+$/.test(h.host)).host);
    user = await createUser('site', 'operator', [host]);
    session = await login(user.name, user.password);
  });
  after(async () => { await user?.remove(); await removeTestRules(); });

  let issues = null;
  test('menu holds only the simple screens', async () => {
    const { page, take, close } = await openPage(chrome.browser, { session, user: user.name });          // "advanced" in the browser must not help
    await page.goto(BASE + '/');
    await settled(page, '#tab-ozet');
    assert.equal(await page.$eval('body', b => b.dataset.scoped), '1');
    // the Attacks screen comes with the paid modules
    const attacks = await page.$('#tab-saldiri') ? ['saldiri'] : [];
    if (!await missing('/api/threat/scores')) assert.equal(attacks.length, 1);
    assert.deepEqual(await page.$$eval('#tabs a[data-tab]', l => l.map(a => a.dataset.tab)), ['ozet', ...attacks, 'engel', 'siteler', 'ayarlar']);
    for (const sel of ['#qb-pop', '#gm-pop', '#side-mode']) assert.equal(await visible(page, sel), false, sel);
    for (const id of [...attacks, 'engel', 'siteler']) {
      await page.evaluate(h => { location.hash = h; }, id);
      await settled(page, '#tab-' + id);
    }
    assert.deepEqual(await page.$$eval('#s-sites .s-site b', l => l.map(e => e.textContent)).then(l => l.filter(h => h !== host)), [], 'no other site is listed');
    issues = take();
    await close();
  });

  test('those screens request nothing the account may not see', () => assert.deepEqual(issues, []));

  test('statistics cover only that site', async () => {
    const { status, json } = await request('/api/stats?m=60', { session });
    assert.equal(status, 200);
    assert.ok(json.hosts.length > 0);
    assert.deepEqual([...new Set(json.hosts.map(h => bare(h.host)))], [host]);
  });

  test('everything about the whole server is refused', async () => {
    for (const path of ['/api/users', ...(await missing('/api/mem/overview') ? [] : ['/api/mem/overview'])]) assert.equal((await request(path, { session })).status, 403, path);
    assert.equal(await wsStatus('/ws', { session }), 403);
    assert.equal(await wsStatus('/ws', asAdmin), 101, 'the same handshake works for an admin');
    assert.equal((await post('/api/mode', NO_MODE, { session })).status, 403);
  });

  test('cannot block an address on every site', async () => {
    assert.equal((await banTestIp({ session })).status, 403);
    assert.deepEqual(await testRules(), []);
  });
});
