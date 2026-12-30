// Settings sections, languages, and the simple mode's status and suggestion flow.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ADMIN, adminGet, asAdmin, BASE, launch, missing, openPage, post, ROOT, settled, TEST_IP, visible } from './helpers.mjs';

const json = path => JSON.parse(readFileSync(join(ROOT, path), 'utf8'));
let chrome;
before(async () => { chrome = await launch(); });
after(async () => { await chrome?.close(); });
const open = o => openPage(chrome.browser, { session: asAdmin.session, user: ADMIN, ...o });

test('every settings section opens by its address', async t => {
  const first = await open();
  await first.page.goto(BASE + '/#ayarlar');
  await first.page.waitForSelector('#a-secs [data-s]');
  const ids = await first.page.$$eval('#a-secs [data-s]', l => l.map(b => b.dataset.s));
  await first.close();
  for (const id of ['general', 'account', 'users', 'access', 'alerts', 'backup', 'audit']) assert.ok(ids.includes(id), id);
  // sections of paid modules: there when the build has them; without a licence they only say so
  const paid = { digest: '/api/digest', mcp: '/api/mcp/info', integrations: '/api/abuse' };
  for (const id of ids) {
    await t.test(id, async t => {
      const why = paid[id] && await missing(paid[id]);
      if (why) return t.skip(why);
      const { page, take, close } = await open();          // new page: the address alone has to be enough
      await page.goto(`${BASE}/#ayarlar?s=${id}`);
      await settled(page, `.set-sec[aria-labelledby="a-t-${id}"]`);
      assert.equal(await page.$eval('#a-secs [aria-selected="true"]', b => b.dataset.s), id);
      assert.equal(await visible(page, '#a-err'), false);
      if (id === 'account') {
        const rows = await page.$$eval('#ac-sess tbody tr', l => l.map(r => ({ current: !!r.querySelector('.tag.ok'), logout: !!r.querySelector('a[href="/logout"]') })));
        assert.deepEqual(rows.filter(r => r.current), [{ current: true, logout: true }], 'this session is listed once');
      }
      assert.deepEqual(take(), []);
      await close();
    });
  }
});

test('English: menu titles', async () => {
  const { page, take, close } = await open({ lang: 'en' });
  await page.goto(BASE + '/#genel');
  await settled(page, '#tab-genel');
  const en = json('web/src/locales/en/shell.json').tab;
  const menu = await page.$$eval('#tabs a[data-tab]', l => l.map(a => [a.dataset.tab, a.textContent]));
  assert.ok(menu.length >= 12);
  assert.deepEqual(menu, menu.map(([id]) => [id, en[id]]));
  assert.equal(await page.$eval('html', e => e.lang), 'en');
  assert.deepEqual(take(), []);
  await close();
});

test('error texts follow the language, the error code does not', async () => {
  const [tr, en] = await Promise.all(['tr', 'en'].map(lang => post('/api/ip/xx/note', { note: '' }, { ...asAdmin, lang })));
  assert.equal(tr.status, 400);
  assert.equal(en.status, 400);
  assert.equal(tr.json.err, 'geçersiz IP');
  assert.equal(en.json.err, json('locales/en.json')['geçersiz IP']);
  assert.notEqual(en.json.err, tr.json.err);
  assert.match(tr.json.err_code, /^E[0-9a-f]{8}$/);
  assert.equal(en.json.err_code, tr.json.err_code);
});

test('simple mode: verdict and recent actions', async () => {
  const { page, take, close } = await open({ mode: 'simple' });
  await page.goto(BASE + '/');
  await settled(page, '#tab-ozet');
  assert.match(await page.$eval('#s-verdict', e => e.className), /\b(ok|warn|bad)\b/);
  assert.ok((await page.$eval('#s-verdict h2', e => e.innerText.trim())).length > 5);
  assert.ok(await visible(page, '#s-recent .au-recent h3'));
  assert.ok(await visible(page, '#s-recent .s-list, #s-recent .empty:not(.err)'), 'a list, or the note that nothing was done');
  assert.deepEqual(take(), []);
  await close();
});

test('simple mode: Apply on a suggestion shows the preview, Cancel creates nothing', async t => {
  const why = await missing('/api/threat/suggestions?m=60');
  if (why) return t.skip(why);
  const { page, take, close } = await open({ mode: 'simple' });
  const { items } = await adminGet('/api/threat/suggestions?m=60');
  if (!items.length) {
    // Quiet hour: the page gets a made-up suggestion for the documentation address. The server is not touched.
    t.diagnostic('no suggestion right now; using a made-up one');
    const body = JSON.stringify({ m: 60, items: [{ id: 'e2e', kind: 'ip', value: TEST_IP, host: null, action: 'challenge', duration: '1h', reason: 'e2e', source: 'e2e', est: { requests: 0, ips: 0, verified_bots: 0 } }] });
    await page.setRequestInterception(true);
    page.on('request', r => (r.url().includes('/api/threat/suggestions') ? r.respond({ status: 200, contentType: 'application/json', body }) : r.continue()));
  }
  // Automatic protection adds and removes rules all the time, so the total says nothing: compare what this admin created.
  const mine = async () => (await adminGet('/api/bans?all=1')).filter(r => r.created_by === ADMIN).length;
  const before = await mine();
  await page.goto(BASE + '/#saldiri');
  await settled(page, '#tab-saldiri');
  await page.click('#s-sug [data-apply]');
  await page.waitForSelector('.decide-dlg .s-facts dd', { visible: true });
  await page.waitForSelector('.decide-dlg [data-send]:not([disabled])');          // the measured effect has arrived
  assert.ok((await page.$eval('.decide-dlg .s-impact', e => e.innerText.trim())).length > 10);
  await page.click('.decide-dlg .dlg-foot [data-x]');
  assert.equal(await visible(page, '#modal'), false);
  await page.waitForNetworkIdle({ idleTime: 400 });
  assert.deepEqual(take(), [], 'no write request left the page');
  assert.equal(await mine(), before);
  await close();
});
