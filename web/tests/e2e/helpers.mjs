// Shared parts of the end-to-end tests: HTTP client, test accounts, browser pages.
// The admin session comes from run.mjs through the environment; the tests are not meant to run without it.
import http from 'node:http';
import https from 'node:https';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import puppeteer from 'puppeteer-core';

export const BASE = (process.env.SP_URL || 'https://127.0.0.1:6969').replace(/\/+$/, '');
export const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const TEST_IP = '203.0.113.250';          // RFC 5737 documentation address: the only address a test may block
export const ADMIN = 'e2e.admin';
export const newPassword = () => randomBytes(18).toString('base64url');

// ---------- server CLI ----------
export const cli = (...args) => execFileSync(process.env.SP_BIN || join(ROOT, 'rs/target/release/serverperimeter'), args, { cwd: ROOT, env: { SERVERPERIMETER_HOME: ROOT, ...process.env }, encoding: 'utf8' });

// ---------- HTTP ----------
// Not fetch(): the certificate is for another host name, and only these requests should skip the check.
function open(path, { method = 'GET', headers = {}, body, session, key, lang } = {}) {
  const u = new URL(path, BASE);
  const h = { ...headers };
  if (session) h.Cookie = 'hpm=' + session;
  if (key) h.Authorization = 'Bearer ' + key;
  if (lang) h['X-SP-Lang'] = lang;
  let data = body;
  if (body !== undefined && typeof body !== 'string') { data = JSON.stringify(body); h['Content-Type'] = 'application/json'; }
  if (data !== undefined) h['Content-Length'] = Buffer.byteLength(data);
  const req = (u.protocol === 'https:' ? https : http).request(u, { method, headers: h, rejectUnauthorized: false, agent: false, timeout: 60000 });
  req.on('timeout', () => req.destroy(new Error(`${method} ${path}: no answer in 60 s`)));
  req.end(data);
  return req;
}

/** → {status, headers, text, json}; json is null when the answer is not JSON. Redirects are not followed. */
export function request(path, opts) {
  return new Promise((resolve, reject) => {
    const req = open(path, opts);
    req.on('error', reject);
    req.on('response', res => {
      const parts = [];
      res.on('data', d => parts.push(d));
      res.on('error', reject);
      res.on('end', () => {
        const text = Buffer.concat(parts).toString('utf8');
        let json = null;
        if ((res.headers['content-type'] || '').includes('json')) json = JSON.parse(text);
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
  });
}

export const post = (path, body, opts) => request(path, { ...opts, method: 'POST', body });

/** Status of a WebSocket handshake; 101 = accepted (closed at once). */
export function wsStatus(path, opts) {
  return new Promise((resolve, reject) => {
    const req = open(path, { ...opts, headers: { Connection: 'Upgrade', Upgrade: 'websocket', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': randomBytes(16).toString('base64') } });
    req.on('error', reject);
    req.on('upgrade', (res, socket) => { socket.destroy(); resolve(res.statusCode); });
    req.on('response', res => { res.resume(); resolve(res.statusCode); });
  });
}

const form = o => new URLSearchParams(o).toString();
export const loginRequest = (user, password) => request('/login', { method: 'POST', body: form({ user, password }), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });

/** Signs in over HTTP → session cookie value. */
export async function login(user, password) {
  const r = await loginRequest(user, password);
  const m = /(?:^|;\s*)hpm=([^;]+)/.exec((r.headers['set-cookie'] || []).join('; '));
  if (r.status !== 302 || !m) throw new Error(`sign-in of ${user} failed: HTTP ${r.status}`);
  return m[1];
}

export const asAdmin = { get session() { return process.env.E2E_ADMIN_SESSION; } };          // run.mjs signs in after loading this file

function ok(r, what) {
  if (r.status !== 200) throw new Error(`${what}: HTTP ${r.status} ${r.text.slice(0, 200)}`);
  return r.json;
}
export const adminGet = async path => ok(await request(path, asAdmin), 'GET ' + path);

/** Why the panel does not have the paid module that answers `path` (402: another build, or no licence); '' when it does. */
export async function missing(path) {
  const r = await request(path, asAdmin);
  return r.status === 402 ? `not in this panel: ${r.json?.module || path}` : '';
}

// ---------- test accounts ----------
/** Creates e2e.<suffix>; → {name, password, remove()}. */
export async function createUser(suffix, role, hosts = null) {
  const name = 'e2e.' + suffix, password = newPassword();
  const { users } = ok(await post('/api/users', { op: 'create', name, password, role, hosts }, asAdmin), 'create ' + name);
  const { id } = users.find(u => u.name === name);
  return { name, password, remove: async () => ok(await post('/api/users', { op: 'delete', id }, asAdmin), 'delete ' + name) };
}

/** Active rules (allow rules too) whose target lies in 203.0.113.0/24. */
export const testRules = async () => (await adminGet('/api/bans?all=1')).filter(r => r.value.startsWith('203.0.113.'));

export async function removeTestRules() {
  const rules = await testRules();
  for (const r of rules) ok(await post('/api/unban', { id: r.id }, asAdmin), 'remove rule ' + r.value);
  return rules;
}

// ---------- browser ----------
// POST endpoints that only calculate (same list as _READ_POST in rs/src/auth.rs)
const READ_POST = /\/(simulate|explain|ipstate|ipclass|scores|trace|preview|check)(\/|$)/;

export async function launch() {
  const dir = mkdtempSync(join(tmpdir(), 'gw-e2e-'));
  const browser = await puppeteer.launch({
    executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome-stable', headless: true, userDataDir: dir,
    args: ['--no-sandbox', '--ignore-certificate-errors', '--disable-dev-shm-usage'],
  });
  return { browser, close: async () => { await browser.close(); rmSync(dir, { recursive: true, force: true, maxRetries: 5 }); } };
}

/**
 * Page in its own cookie jar. `issues` collects console errors, page errors, failed requests, answers >= 400 and any
 * request that would change something; take() returns and empties it.
 */
export async function openPage(browser, { session, user, mode = 'advanced', lang = 'tr', width = 1440, height = 900 } = {}) {
  const ctx = await browser.createBrowserContext();
  if (session) await ctx.setCookie({ name: 'hpm', value: session, domain: new URL(BASE).hostname, path: '/', secure: BASE.startsWith('https:'), httpOnly: true, sameSite: 'Strict' });
  const page = await ctx.newPage();
  page.setDefaultTimeout(30000);
  await page.setViewport({ width, height });
  await page.evaluateOnNewDocument((u, m, l) => {
    localStorage.setItem('hpm.lang', l);
    if (u) { localStorage.setItem('hpm.mode.' + u, m); localStorage.setItem('hpm.tour.' + u, '1'); }
  }, user || '', mode, lang);
  let issues = [];
  page.on('console', m => { if (m.type() === 'error') issues.push(`console: ${m.text()} ${m.location().url || ''}`); });
  page.on('pageerror', e => issues.push('page error: ' + (e.stack || e.message || e)));
  page.on('requestfailed', r => issues.push(`request failed: ${r.method()} ${r.url()} ${r.failure()?.errorText}`));
  page.on('response', r => { if (r.status() >= 400) issues.push(`HTTP ${r.status()}: ${r.request().method()} ${r.url()}`); });
  page.on('request', r => { if (r.method() !== 'GET' && !READ_POST.test(new URL(r.url()).pathname)) issues.push(`write request: ${r.method()} ${r.url()} ${r.postData() || ''}`); });
  return { page, take: () => { const v = issues; issues = []; return v; }, close: () => ctx.close() };
}

/** Waits until the open screen has loaded: visible text, no "loading" placeholder, no request for 400 ms. */
export async function settled(page, selector) {
  await page.waitForFunction(sel => {
    const el = document.querySelector(sel);
    if (!el || !el.getClientRects().length || el.innerText.trim().length < 20) return false;
    return ![...el.querySelectorAll('.empty')].some(x => x.getClientRects().length && /^(Yükleniyor|Loading)/.test(x.textContent.trim()));
  }, {}, selector);
  await page.waitForNetworkIdle({ idleTime: 400, timeout: 30000 });
}

/** Elements reaching past the right edge of the page; [] when the page does not scroll sideways. */
export const overflow = page => page.evaluate(() => {
  const root = document.documentElement, w = root.clientWidth;
  const wide = Math.max(root.scrollWidth, document.body.scrollWidth);
  if (wide <= w) return [];
  const name = e => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (typeof e.className === 'string' && e.className ? '.' + e.className.trim().split(/\s+/).join('.') : '');
  const out = [...document.querySelectorAll('body *')].filter(e => e.getBoundingClientRect().right > w + 1).slice(0, 6).map(name);
  return [`page is ${wide}px wide in a ${w}px window`, ...out];
});

export const visible = (page, selector) => page.$eval(selector, e => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden').catch(() => false);
