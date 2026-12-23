#!/usr/bin/env node
// snugward-scan: finds API keys and other secrets left lying around in your code and on your Mac.
// It only reads. It makes no network requests, writes no files and never prints a whole key.
import { parseArgs } from 'node:util';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { discoverProjects, defaultProjectRoots } from '../src/core/discover.js';
import { SKIP_DIRS } from '../src/core/fsutil.js';
import { applyExposure } from '../src/core/exposure.js';
import { crossProjectReuse, guardFinding, isIgnoredByFile, loadSnugwardIgnores } from '../src/core/findings.js';
import { sortFindings } from '../src/core/score.js';
import { c, dot, progressBar } from './terminal.js';
import secrets from '../src/scanners/repo/secrets.js';
import credentials from '../src/scanners/mac/credentials.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const IS_MAC = process.platform === 'darwin';

// A partial clone downloads missing history when git reads it. Stay offline instead (git 2.45+).
process.env.GIT_NO_LAZY_FETCH = '1';

// The credentials check also looks at settings that aren't keys. Those belong to the full app.
const NOT_KEYS = new Set(['agent.bypass-permissions', 'agent.wildcard-bash', 'agent.mcp-unpinned-package',
  'credential.loose-permissions', 'credential.ssh-dir-permissions', 'credential.ssh-key-permissions', 'credential.git-helper-store']);

const HELP = `
  ${c.bold('snugward-scan')} ${c.gray(`v${VERSION}`)}  finds API keys left lying around on your Mac

  snugward-scan [folders…]      scan these folders (default: the current folder)
                                and the usual places keys end up in your home folder

    --history                   also search every past commit (slower)
    --folders-only              skip your home folder's credential files, shell history and AI app configs
    --all                       list low-priority findings too
    --json                      print the results as JSON
    --fail-on <severity>        exit with code 1 at this severity or above: ${SEVERITIES.slice(0, 4).join(', ')}
    --help, --version

  ${c.gray('Read-only and offline: no network requests, no files written, keys are always masked.')}
  ${c.gray('To hide a false positive, put its id or rule in a .snugwardignore file in that project.')}
`;

function fail(message) {
  console.error(`  ${message}\n  Run snugward-scan --help for the options.`);
  process.exit(2);
}

function options() {
  try {
    return parseArgs({ allowPositionals: true, options: {
      history: { type: 'boolean' }, 'folders-only': { type: 'boolean' }, all: { type: 'boolean' }, json: { type: 'boolean' },
      'fail-on': { type: 'string' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
    } });
  } catch (e) { return fail(e.message.split('. ')[0] + '.'); }
}

async function folders(args) {
  const home = os.homedir();
  const list = (args.length ? args : [process.cwd()]).map((a) => path.resolve(a.replace(/^~(?=$|\/)/, home)));
  for (const dir of list) {
    if (!existsSync(dir)) fail(`${dir} doesn't exist.`);
    if (!statSync(dir).isDirectory()) fail(`${dir} isn't a folder.`);
  }
  // The home folder itself is mostly not code: look in the usual code folders instead.
  const out = [];
  for (const dir of list) out.push(...(dir === home ? await defaultProjectRoots({ home }) : [dir]));
  const projects = await discoverProjects(out);
  return [...projects, ...out.flatMap((root) => looseFolders(root, projects))];
}

/** The parts of a folder that belong to no project: a scripts folder next to your repos, or files beside them. */
function looseFolders(root, projects) {
  const list = [];
  const add = (dir, shallow) => {
    if (!list.some((p) => p.path === dir)) list.push({ name: path.relative(root, dir) || path.basename(dir) || dir, path: dir, isGit: false, kinds: [], shallow });
  };
  (function visit(dir) {
    if (projects.some((p) => p.path === dir || dir.startsWith(p.path + path.sep))) return;
    if (!projects.some((p) => p.path.startsWith(dir + path.sep))) return add(dir, false);
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (entries.some((e) => e.isFile())) add(dir, true);
    for (const e of entries) if (e.isDirectory() && !e.name.startsWith('.') && !SKIP_DIRS.has(e.name)) visit(path.join(dir, e.name));
  }(root));
  return list;
}

async function scan(projects, { history, home, onProgress }) {
  const raw = new Set();
  const problems = [];
  const ctx = {
    home: os.homedir(), online: false, history: Boolean(history),
    log: (message) => { if (/only part of the git history/.test(message)) problems.push(message.replace('secrets: only', 'Only')); }, attach: () => {},
    registerSecret: (v) => { if (v != null && String(v).length >= 6) raw.add(String(v)); },
  };
  const found = [];
  const total = projects.length + (home ? 1 : 0);
  let done = 0;
  const job = async (label, work) => {
    try { found.push(...await work()); } catch (e) { problems.push(`Couldn't finish ${label}: ${e?.message || e}`); }
    onProgress(++done, total, label);
  };
  const queue = projects.map((p) => () => job(p.name, async () => (await secrets.run(p, ctx)).map((f) => ({ ...f, project: f.project || p.name }))));
  if (home) queue.unshift(() => job('this Mac', async () => (await credentials.run(ctx)).filter((f) => !NOT_KEYS.has(f.ruleId))));
  await Promise.all(Array.from({ length: 4 }, async () => { while (queue.length) await queue.shift()(); }));

  found.push(...crossProjectReuse(found));
  const rules = await loadSnugwardIgnores(projects);
  const unique = [...new Map(found.map((f) => guardFinding(f, raw)).map((f) => [f.id, f])).values()];
  const open = unique.filter((f) => !isIgnoredByFile(f, rules));
  await applyExposure(open, projects, { online: false });
  return { findings: sortFindings(open), ignored: unique.length - open.length, problems };
}

const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const cut = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

function print({ findings, ignored, problems }, { all, what, seconds, history }) {
  const width = Math.min(process.stdout.columns || 100, 110);
  const shown = findings.filter((f) => all || !['low', 'info'].includes(f.severity));
  console.log(`\n  ${c.bold('snugward-scan')}  ${c.gray(`${what} in ${seconds}s`)}\n`);
  for (const sev of SEVERITIES) {
    const list = shown.filter((f) => f.severity === sev);
    if (!list.length) continue;
    console.log(`  ${dot(sev)} ${c.bold(sev.toUpperCase())} ${c.gray(`(${list.length})`)}\n`);
    for (const f of list) {
      const where = [f.project, f.location?.file && f.location.file + (f.location.line ? `:${f.location.line}` : ''), f.location?.detail].filter(Boolean).join(' · ');
      console.log(`    ${c.bold(cut(f.title, width - 6))}`);
      if (where) console.log(`    ${c.gray(cut(where, width - 6))}`);
      if (f.evidence) console.log(`    ${cut(f.evidence, width - 6)}`);
      if (f.exposure) console.log(`    ${f.exposure.label}${f.confidence === 'possible' ? c.gray(' · may be a false positive') : ''}`);
      if (f.fix?.steps?.[0]) console.log(`    ${c.green('→')} ${cut(f.fix.steps[0], width - 8)}`);
      console.log(`    ${c.gray(`id ${f.id}`)}\n`);
    }
  }
  if (!shown.length) console.log(`  ${c.green('✓')} No leaked keys found.${history ? '' : c.gray(' Add --history to search past commits too.')}\n`);
  const hidden = findings.length - shown.length;
  if (hidden) console.log(c.gray(`  ${count(hidden, 'low-priority finding')} hidden. Add --all to see ${hidden === 1 ? 'it' : 'them'}.`));
  if (ignored) console.log(c.gray(`  ${count(ignored, 'finding')} hidden by .snugwardignore.`));
  for (const p of problems) console.log(c.yellow(`  ${p}.`));
  if (shown.length) console.log(c.gray('  Snugward, the $5 Mac app, fixes these and blocks new ones at git commit: https://snugward.site'));
  console.log('');
}

const { values: o, positionals } = options();
if (o.version) { console.log(VERSION); process.exit(0); }
if (o.help) { console.log(HELP); process.exit(0); }
const limit = o['fail-on'] === undefined ? -1 : SEVERITIES.indexOf(o['fail-on']);
if (o['fail-on'] !== undefined && (limit < 0 || limit > 3)) fail(`--fail-on must be one of: ${SEVERITIES.slice(0, 4).join(', ')}.`);

const started = Date.now();
const projects = await folders(positionals);
const home = IS_MAC && !o['folders-only'];
const live = process.stderr.isTTY && !o.json;
const result = await scan(projects, { history: o.history, home,
  onProgress: (done, total, label) => { if (live) process.stderr.write(`\r\x1b[2K${progressBar(done, total, label)}`); } });
if (live) process.stderr.write('\r\x1b[2K');

if (o.json) console.log(JSON.stringify({ version: VERSION, folders: projects.map((p) => p.path), scannedHome: home, ...result }, null, 2));
else print(result, { all: o.all, history: o.history, seconds: ((Date.now() - started) / 1000).toFixed(1), what: `checked ${count(projects.length, 'folder')}${home ? ' and this Mac' : ''}` });
if (limit >= 0 && result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= limit)) process.exitCode = 1;
else if (result.problems.length) process.exitCode = 2;
