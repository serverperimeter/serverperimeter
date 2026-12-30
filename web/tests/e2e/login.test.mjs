import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { BASE, createUser, launch, loginRequest, openPage, request, settled, visible } from './helpers.mjs';

let chrome, user;
before(async () => { user = await createUser('login', 'viewer'); chrome = await launch(); });
after(async () => { await chrome?.close(); await user?.remove(); });

test('a page without a session leads to the sign-in page, the API answers 401', async () => {
  for (const path of ['/', '/setup', '/ip/203.0.113.250']) {
    const r = await request(path);
    assert.equal(r.status, 302, path);
    assert.equal(new URL(r.headers.location, BASE).pathname, '/login', path);
  }
  for (const path of ['/api/stats', '/api/users', '/ws', '/mcp']) assert.equal((await request(path, { method: path === '/mcp' ? 'POST' : 'GET' })).status, 401, path);
  assert.equal((await request('/api/stats', { session: 'not-a-session' })).status, 401);
});

test('wrong password shows an error, the right one opens the panel, signing out ends the session', async () => {
  const { page, close } = await openPage(chrome.browser, { user: user.name, mode: 'simple' });
  const submit = async password => {
    await page.$eval('#user', e => { e.value = ''; });
    await page.type('#user', user.name);
    await page.type('#password', password);
    const [res] = await Promise.all([page.waitForNavigation(), page.click('form button[type="submit"]')]);
    return res.status();
  };
  await page.goto(BASE + '/');
  assert.equal(new URL(page.url()).pathname, '/login');

  assert.equal(await submit('wrong-password'), 401);
  assert.ok(await visible(page, '.dlg-err'), 'error message is visible');
  assert.ok((await page.$eval('.dlg-err', e => e.textContent.trim())).length > 10);
  assert.equal(await page.$eval('#user', e => e.value), user.name, 'the user name is kept');

  assert.equal(await submit(user.password), 200);
  assert.equal(new URL(page.url()).pathname, '/');
  await settled(page, '#tab-ozet');
  assert.equal(await page.$eval('#ui-user', e => e.textContent), user.name);

  const session = (await page.browserContext().cookies()).find(c => c.name === 'hpm');
  assert.ok(session.httpOnly && session.sameSite === 'Strict' && session.secure === BASE.startsWith('https:'), 'cookie flags');
  assert.equal((await request('/api/me', { session: session.value })).json.name, user.name);

  await Promise.all([page.waitForNavigation(), page.$eval('a.out[href="/logout"]', e => e.click())]);
  assert.equal(new URL(page.url()).pathname, '/login');
  assert.equal((await request('/api/me', { session: session.value })).status, 401, 'the old cookie no longer works');
  await close();
});

// From another address the failures also lock that address, and every later sign-in of the run with it.
const local = ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(BASE).hostname);
test('five failures lock the user name', { skip: local ? false : 'only over a loopback address' }, async () => {
  const name = 'e2e.lock-' + randomBytes(4).toString('hex');          // never created: the lock works on the name alone
  for (let i = 1; i <= 5; i++) assert.equal((await loginRequest(name, 'wrong-password')).status, 401, `attempt ${i}`);
  assert.equal((await loginRequest(name, 'wrong-password')).status, 429, 'attempt 6');
  assert.equal((await loginRequest(user.name, user.password)).status, 302, 'other users still get in');
});
