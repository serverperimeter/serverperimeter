// Every screen, at desktop and phone width: it shows content, nothing fails in the background, the page does not scroll sideways.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { ADMIN, adminGet, asAdmin, BASE, launch, openPage, overflow, settled } from './helpers.mjs';

const SIZES = [{ width: 1440, height: 900 }, { width: 390, height: 844 }];
let chrome;
before(async () => { chrome = await launch(); });
after(async () => { await chrome?.close(); });

const open = (size, mode) => openPage(chrome.browser, { session: asAdmin.session, user: ADMIN, mode, ...size });

async function checkTab({ page, take }, hash) {
  const id = hash.split('?')[0];
  await page.evaluate(h => { location.hash = h; }, hash);
  await settled(page, '#tab-' + id);
  assert.equal(await page.$eval('#upd', e => e.classList.contains('bad') && e.title), false, 'the last refresh failed');
  assert.deepEqual([...take(), ...await overflow(page)], []);
}

for (const size of SIZES) {
  describe(`${size.width} px`, () => {
    for (const mode of ['advanced', 'simple']) {
      test(`${mode} mode`, async t => {
        const p = await open(size, mode);
        await p.page.goto(BASE + '/');
        await p.page.waitForSelector('#tabs a[data-tab]');
        const tabs = await p.page.$$eval('#tabs a[data-tab]', l => l.map(a => a.dataset.tab));
        assert.ok(tabs.length >= (mode === 'simple' ? 4 : 12), 'menu: ' + tabs);
        if (mode === 'simple') tabs.push('site?h=' + encodeURIComponent((await adminGet('/api/health'))[0].host));
        for (const tab of tabs) await t.test(tab, () => checkTab(p, tab));
        await p.close();
      });
    }

    test('IP profile', async () => {
      const { ips } = await adminGet('/api/stats');
      const ip = (ips.find(r => !r.protected) || ips[0]).ip;
      const { page, take, close } = await open(size, 'advanced');
      await page.goto(`${BASE}/ip/${ip}`);
      await page.waitForFunction(v => document.querySelector('#ipp').innerText.includes(v), {}, ip);
      await settled(page, '#ipp');
      assert.deepEqual([...take(), ...await overflow(page)], [], ip);
      await close();
    });
  });
}
