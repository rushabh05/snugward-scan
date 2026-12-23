// Runs the scanner with a made-up home folder and made-up keys. On macOS it runs in a sandbox that refuses all
// network access and every file write. SNUGWARD_SCAN_BIN tests another copy, such as the packed one.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const bin = process.env.SNUGWARD_SCAN_BIN || fileURLToPath(new URL('../bin/snugward-scan.js', import.meta.url));
const T = mkdtempSync(path.join(os.tmpdir(), 'snug-free-'));
test.after(() => rmSync(T, { recursive: true, force: true }));

// Made-up keys, built from parts so this file never holds one.
const rnd = (n, seed) => Array.from({ length: n }, (_, i) => 'aB3dE5fG7hJ9kLmN2pQrS4tUvW6xYz8'[(i * 7 + seed * 11 + ((i * i) % 13)) % 31]).join('');
const STRIPE = 'sk_' + 'live_' + rnd(40, 1);
const GITHUB = 'gh' + 'p_' + rnd(36, 2);
const OLD = 'sk_' + 'live_' + rnd(40, 3);
const HISTORY = 'gh' + 'p_' + rnd(36, 4);

const home = path.join(T, 'home');
const code = path.join(home, 'Projects');
const git = (dir, ...a) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...a], { stdio: 'pipe', env: { ...process.env, HOME: home } });
mkdirSync(path.join(code, 'pushed/src'), { recursive: true });
mkdirSync(path.join(code, 'loose'), { recursive: true });
execFileSync('git', ['init', '-q', '--bare', path.join(T, 'remote.git')]);
const repo = path.join(code, 'pushed');
git(repo, 'init', '-q', '-b', 'main');
writeFileSync(path.join(repo, 'package.json'), '{"name":"pushed"}');
writeFileSync(path.join(repo, '.gitignore'), '.env\n');
writeFileSync(path.join(repo, '.env'), `STRIPE_KEY=${STRIPE}\n`);
writeFileSync(path.join(repo, 'src/old.js'), `export const k = '${OLD}';\n`);
git(repo, 'add', '.'); git(repo, 'commit', '-qm', 'one');
rmSync(path.join(repo, 'src/old.js'));
writeFileSync(path.join(repo, 'src/pay.js'), `import Stripe from 'stripe';\nexport const s = new Stripe('${STRIPE}');\n`);
git(repo, 'add', '-A'); git(repo, 'commit', '-qm', 'two');
git(repo, 'remote', 'add', 'origin', path.join(T, 'remote.git')); git(repo, 'push', '-q', 'origin', 'main');
writeFileSync(path.join(code, 'loose/notes.py'), `token = "${GITHUB}"\n`);
writeFileSync(path.join(code, 'beside.py'), `token = "${GITHUB}"\n`);
writeFileSync(path.join(home, '.zsh_history'), `: 1700000000:0;export GH_TOKEN=${HISTORY}\n`);

// macOS can refuse the scanner (and the git it starts) all network access and every file write.
const SANDBOX = '(version 1)(allow default)(deny network*)(deny file-write* (require-not (literal "/dev/null")))';
const scan = (args, { cwd = T } = {}) => {
  const cmd = process.platform === 'darwin' ? ['/usr/bin/sandbox-exec', '-p', SANDBOX, process.execPath] : [process.execPath];
  return spawnSync(cmd[0], [...cmd.slice(1), bin, ...args], { cwd, encoding: 'utf8', env: { PATH: process.env.PATH, HOME: home, NO_COLOR: '1' } });
};
const snapshot = (dir) => readdirSync(dir, { recursive: true }).map((f) => { const s = statSync(path.join(dir, f)); return `${f} ${s.size} ${s.mtimeMs}`; }).sort().join('\n');
const noRawKey = (r) => { for (const k of [STRIPE, GITHUB, OLD, HISTORY]) assert.ok(!(r.stdout + r.stderr).includes(k.slice(8, 30)), 'a key was printed'); };

test('finds keys in code, loose files and shell history, offline and without writing anything', () => {
  const before = snapshot(home);
  const r = scan(['~/Projects', '--json']);
  assert.equal(r.status, 0, r.stderr);
  noRawKey(r);
  const j = JSON.parse(r.stdout);
  assert.deepEqual(j.problems, []);
  const at = (file) => j.findings.find((f) => f.location?.file === file);
  assert.equal(at('src/pay.js').exposure.level, 'pushed');
  assert.equal(at('src/pay.js').severity, 'critical');
  assert.equal(at('src/pay.js').fix.action, undefined, 'the free scanner offers no fixes');
  assert.equal(at('notes.py').exposure.level, 'local', 'a folder next to the projects');
  assert.ok(at('beside.py'), 'a file next to the projects');
  assert.equal(new Set(j.folders).size, j.folders.length);
  assert.ok(!at('.env'), 'an untracked .env is where keys belong');
  assert.ok(!at('src/old.js'), 'history is off by default');
  if (process.platform === 'darwin') assert.ok(j.findings.some((f) => f.ruleId === 'credential.shell-history-secret'));
  assert.equal(snapshot(home), before, 'nothing changed on disk');
});

test('--history finds a deleted key', () => {
  const r = scan(['~/Projects', '--history', '--folders-only', '--json']);
  noRawKey(r);
  const f = JSON.parse(r.stdout).findings.find((x) => x.location?.file === 'src/old.js');
  assert.ok(f?.tags.includes('git-history'));
  assert.ok(!r.stdout.includes('shell-history'), '--folders-only skips the home folder');
});

test('a staged file is not reported as committed', () => {
  const dir = path.join(T, 'staged'); mkdirSync(dir);
  git(dir, 'init', '-q', '-b', 'main');
  writeFileSync(path.join(dir, 'a.js'), `export const k = '${STRIPE}';\n`);
  git(dir, 'add', '.');
  const level = (file) => JSON.parse(scan([dir, '--folders-only', '--json']).stdout).findings.find((f) => f.location.file === file).exposure.level;
  assert.equal(level('a.js'), 'local', 'no commits yet');
  git(dir, 'commit', '-qm', 'one');
  assert.equal(level('a.js'), 'committed');
  writeFileSync(path.join(dir, 'b.js'), `export const k = '${GITHUB}';\n`);
  git(dir, 'add', '.');
  assert.equal(level('b.js'), 'local', 'a new file that is only staged');
});

test('readable output, exit codes and ignore files', () => {
  const r = scan(['~/Projects', '--fail-on', 'critical']);
  assert.equal(r.status, 1);
  noRawKey(r);
  assert.match(r.stdout, /CRITICAL/); assert.match(r.stdout, /src\/pay\.js:2/); assert.match(r.stdout, /Pushed to/);
  assert.ok(!/undefined|snugward (fix|run|vault)/.test(r.stdout));
  assert.equal(scan(['~/Nope']).status, 2);
  assert.equal(scan(['--fail-on', 'huge']).status, 2);
  assert.equal(scan(['--wat']).status, 2);
  assert.equal(scan(['--version']).stdout.trim(), JSON.parse(readFileSync(path.join(path.dirname(bin), '../package.json'), 'utf8')).version);
  writeFileSync(path.join(repo, '.snugwardignore'), 'secret.stripe-live-secret src/*\n');
  const j = JSON.parse(scan([repo, '--folders-only', '--json']).stdout);
  assert.equal(j.ignored, 1); assert.equal(j.findings.length, 0);
  assert.match(scan([repo, '--folders-only']).stdout, /No leaked keys found/);
});
