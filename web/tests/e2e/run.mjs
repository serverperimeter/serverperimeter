// Runs the end-to-end tests against a running panel: creates e2e.admin, runs every *.test.mjs, then removes everything
// the tests may have left behind. Usage: npm run e2e [-- file name part…]
import { spawn } from 'node:child_process';
import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ADMIN, BASE, cli, login, removeTestRules } from './helpers.mjs';

const dir = fileURLToPath(new URL('.', import.meta.url));
const rows = text => text.split('\n').map(l => l.trim().split(/\s+/)).filter(f => f[0]);
const users = () => rows(cli('user', 'list')).map(f => ({ name: f[0], admin: f[1] === 'admin' && !f.includes('disabled') }));
const isTest = name => name.toLowerCase().startsWith('e2e.');

// Rules go first: removing them needs a session. Every step runs even if an earlier one fails.
async function sweep({ rules, accounts = true }) {
  const removed = [], failed = [];
  const step = async (what, fn) => { try { await fn(); } catch (e) { failed.push(`${what}: ${String(e.stderr || e.message).trim()}`); } };
  if (rules) await step('rules', async () => { for (const r of await removeTestRules()) removed.push(`rule #${r.id} ${r.action} ${r.value}`); });
  if (!accounts) return { removed, failed };
  await step('keys', async () => {
    for (const f of rows(cli('key', 'list'))) {
      if (!f[1].startsWith('e2e-') || f.includes('revoked')) continue;
      await step('key ' + f[1], () => { cli('key', 'revoke', f[0]); removed.push(`key #${f[0]} ${f[1]}`); });
    }
  });
  await step('users', async () => {
    for (const u of users().filter(x => isTest(x.name))) await step('user ' + u.name, () => { cli('user', 'del', u.name); removed.push('user ' + u.name); });
  });
  return { removed, failed };
}

function runTests(env, only) {
  const files = readdirSync(dir).filter(f => f.endsWith('.test.mjs') && (!only.length || only.some(o => f.includes(o)))).sort();
  if (!files.length) throw new Error('no test file matches: ' + only.join(', '));
  // one file at a time: the panel under test is serving real traffic
  const child = spawn(process.execPath, ['--test', '--test-concurrency=1', '--test-reporter=spec', ...files.map(f => dir + f)], { env, stdio: 'inherit' });
  const stop = () => child.kill('SIGTERM');          // the sweep below still runs
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  return new Promise((resolve, reject) => { child.on('error', reject); child.on('exit', code => resolve(code ?? 1)); });
}

const report = (title, { removed, failed }) => {
  console.log(`${title}: ${removed.length ? 'removed ' + removed.join(', ') : 'nothing to remove'}`);
  for (const f of failed) console.error('  NOT CLEANED: ' + f);
};

// Two runs share the account names, and each would sweep away the other's. A lock whose process is gone is ignored.
const LOCK = fileURLToPath(new URL('../../node_modules/.e2e.lock', import.meta.url));
function lock() {
  for (let i = 0; i < 2; i++) {
    try { writeFileSync(LOCK, String(process.pid), { flag: 'wx' }); process.on('exit', () => rmSync(LOCK, { force: true })); return true; } catch (e) { if (e.code !== 'EEXIST') throw e; }
    try { process.kill(+readFileSync(LOCK, 'utf8'), 0); return false; } catch { rmSync(LOCK, { force: true }); }
  }
  return false;
}
if (!lock()) {
  console.error('Another run is in progress.');
  process.exit(2);
}

let code = 1, signedIn = false;
if (!users().some(u => u.admin && !isTest(u.name))) {
  console.error('The panel needs an admin of its own first: the test admin could not be removed afterwards.');
  process.exit(2);
}
const before = await sweep({ rules: false });
if (before.removed.length || before.failed.length) report('Left over from an earlier run', before);
try {
  // the CLI makes up the password: as an argument it would show in the process list
  const password = /password: (\S+)/.exec(cli('user', 'add', ADMIN, '--role', 'admin'))[1];
  process.env.E2E_ADMIN_SESSION = await login(ADMIN, password);
  signedIn = true;
  const old = await sweep({ rules: true, accounts: false });
  if (old.removed.length || old.failed.length) report('Rules left over from an earlier run', old);
  console.log('Testing ' + BASE);
  code = await runTests(process.env, process.argv.slice(2));
} catch (e) {
  console.error(e.message);
} finally {
  const after = await sweep({ rules: signedIn });
  report('Final sweep', after);
  if (after.failed.length) code = 1;
}
process.exit(code);
