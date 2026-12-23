// Shared helpers for the whole-Mac scanners (and baseline.js / defense modules).
// Everything here is read-only. Commands always go through run() (execFile, no shell),
// always with a timeout, and never with arguments built into shell strings.
import { createHash } from 'node:crypto';
import { promises as fs, constants as FS } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { run } from '../../core/exec.js';
import { listDir } from '../../core/fsutil.js';
import { findingId } from '../../core/ids.js';
import { redact, entropy, isPlaceholder, SECRETISH_NAME_RE } from '../../core/redact.js';

// ---------------------------------------------------------------------------
// Caching + concurrency
// ---------------------------------------------------------------------------

const memoStore = new Map();
/**
 * Memoise an async computation for a short time so several scanners (and the baseline
 * snapshot that runs right after them) share one `codesign`/`lsof`/`launchctl` call.
 * @template T @param {string} key @param {() => Promise<T>} fn @param {number} [ttlMs]
 * @returns {Promise<T>}
 */
export function memo(key, fn, ttlMs = 120_000) {
  const hit = memoStore.get(key);
  if (hit && Date.now() - hit.t < ttlMs) return hit.p;
  const p = Promise.resolve().then(fn);
  memoStore.set(key, { t: Date.now(), p });
  p.catch(() => memoStore.delete(key));
  return p;
}
export function clearMemo() { memoStore.clear(); }

/**
 * Map over items with at most `limit` in flight. Results keep input order. Never rejects:
 * a failing item yields undefined.
 * @template T, R @param {T[]} items @param {number} limit @param {(item: T, i: number) => Promise<R>} fn
 * @returns {Promise<(R|undefined)[]>}
 */
export async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      try { out[i] = await fn(items[i], i); } catch { out[i] = undefined; }
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/** run() with a sensible default timeout for system tools. */
export function sys(cmd, args = [], opts = {}) {
  return run(cmd, args, { timeoutMs: 8000, ...opts });
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

/**
 * Build a Mac Finding with a stable id. `file` is absolute.
 * @param {{ruleId: string, title: string, category: import('../../core/types.js').Category,
 *   severity: import('../../core/types.js').Severity, confidence?: import('../../core/types.js').Confidence,
 *   file?: string, line?: number, detail?: string, extra?: string, evidence?: string, fingerprint?: string,
 *   why: string, steps: string[], action?: import('../../core/types.js').FixAction, tags?: string[]}} f
 * @returns {import('../../core/types.js').Finding}
 */
export function macFinding(f) {
  const location = {};
  if (f.file) location.file = f.file;
  if (f.line) location.line = f.line;
  if (f.detail) location.detail = f.detail;
  /** @type {import('../../core/types.js').Finding} */
  const out = {
    id: findingId(f.ruleId, 'mac', { file: f.file, detail: f.detail }, f.extra ?? ''),
    ruleId: f.ruleId,
    title: f.title,
    category: f.category,
    severity: f.severity,
    confidence: f.confidence ?? 'confirmed',
    target: 'mac',
    why: f.why,
    fix: { steps: f.steps },
  };
  if (Object.keys(location).length) out.location = location;
  if (f.evidence) out.evidence = f.evidence;
  if (f.fingerprint) out.fingerprint = f.fingerprint;
  if (f.action) out.fix.action = f.action;
  if (f.tags?.length) out.tags = f.tags;
  return out;
}

/** chmod FixAction (executed by core/fixes.js). */
export function chmodAction(absPath, mode = '600') {
  return { kind: 'chmod', params: { path: absPath, mode }, label: `Restrict ${path.basename(absPath)} to your user (chmod ${mode})` };
}

/**
 * "~/.aws/credentials" style display path. A Windows home ("C:\\Users\\ana") matches case-insensitively
 * with either slash and shows as "~\\.aws\\credentials".
 */
export function tilde(p, home = os.homedir()) {
  if (!p) return p;
  if (/^[A-Za-z]:[\\/]|^\\\\/.test(String(home))) {
    const h = String(home).replace(/[\\/]+$/, '');
    const s = String(p);
    if (s.toLowerCase() === h.toLowerCase()) return '~';
    const sep = s.charAt(h.length);
    if ((sep === '\\' || sep === '/') && s.slice(0, h.length).toLowerCase() === h.toLowerCase()) return '~' + sep + s.slice(h.length + 1);
    return p;
  }
  return p === home ? '~' : p.startsWith(home + '/') ? '~' + p.slice(home.length) : p;
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

export async function sha256File(p, maxBytes = 20 * 1024 * 1024) {
  try {
    const st = await fs.stat(p);
    if (!st.isFile() || st.size > maxBytes) return null;
    return createHash('sha256').update(await fs.readFile(p)).digest('hex');
  } catch { return null; }
}

export function sha256(s) { return createHash('sha256').update(String(s)).digest('hex'); }

/** Read the first bytes of a file as latin1 (for headers). */
export async function readHead(p, bytes = 4096) {
  let fh;
  try {
    fh = await fs.open(p, 'r');
    const buf = Buffer.alloc(bytes);
    const { bytesRead } = await fh.read(buf, 0, bytes, 0);
    return buf.subarray(0, bytesRead);
  } catch { return null; } finally { await fh?.close().catch(() => {}); }
}

/** Mode bits as a number, or null. */
export async function modeBits(p) {
  try { return (await fs.stat(p)).mode & 0o777; } catch { return null; }
}

export async function canWrite(p) {
  try { await fs.access(p, FS.W_OK); return true; } catch { return false; }
}

/**
 * Probe Full Disk Access without reading anything private: opening the user's TCC.db
 * fails with EPERM unless the responsible app has FDA. We open and immediately close.
 */
export async function hasFullDiskAccess(home = os.homedir()) {
  return memo('fda', async () => {
    try {
      const fh = await fs.open(path.join(home, 'Library/Application Support/com.apple.TCC/TCC.db'), 'r');
      await fh.close();
      return true;
    } catch { return false; }
  }, 600_000);
}

/**
 * Whether we may touch TCC-protected folders (Desktop/Documents/Downloads) without risking a
 * macOS permission prompt: Full Disk Access, or an explicit opt-in.
 * @param {any} ctx
 */
export async function mayTouchProtected(ctx) {
  if (ctx?.allowPrompts || process.env.SNUGWARD_ALLOW_PROMPTS === '1') return true;
  return hasFullDiskAccess(ctx?.home);
}

// ---------------------------------------------------------------------------
// plist / defaults
// ---------------------------------------------------------------------------

/** Parse a plist (xml or binary) via plutil. Falls back to per-key extraction for plists with dates/data. */
export async function readPlist(file, keys = ['Label', 'Program', 'ProgramArguments', 'RunAtLoad', 'KeepAlive', 'BundleProgram', 'AssociatedBundleIdentifiers', 'UserName', 'StartInterval', 'Disabled']) {
  const r = await sys('/usr/bin/plutil', ['-convert', 'json', '-o', '-', '--', file], { timeoutMs: 5000 });
  if (r.code === 0) { try { return JSON.parse(r.stdout); } catch { /* fall through */ } }
  // Fallback: extract the keys we care about one by one.
  const obj = {};
  let any = false;
  await Promise.all(keys.map(async (k) => {
    const j = await sys('/usr/bin/plutil', ['-extract', k, 'json', '-o', '-', '--', file], { timeoutMs: 4000 });
    if (j.code === 0) { try { obj[k] = JSON.parse(j.stdout); any = true; return; } catch { /* */ } }
    const raw = await sys('/usr/bin/plutil', ['-extract', k, 'raw', '-o', '-', '--', file], { timeoutMs: 4000 });
    if (raw.code === 0) { obj[k] = raw.stdout.trim(); any = true; }
  }));
  return any ? obj : null;
}

/**
 * `defaults read` one key. Returns {exists, value} where value is the trimmed text.
 * @param {string} domain @param {string} key @param {{currentHost?: boolean}} [opts]
 */
export async function defaultsRead(domain, key, opts = {}) {
  const args = opts.currentHost ? ['-currentHost', 'read', domain, key] : ['read', domain, key];
  const r = await sys('/usr/bin/defaults', args, { timeoutMs: 5000 });
  if (r.code !== 0) return { exists: false, value: null, error: r.stderr.includes('does not exist') ? 'missing' : 'error' };
  return { exists: true, value: r.stdout.trim() };
}

/** Info.plist of an app bundle -> {id, version, name}. */
export async function appInfo(appPath) {
  return memo(`appinfo:${appPath}`, async () => {
    const pl = await readPlist(path.join(appPath, 'Contents/Info.plist'), ['CFBundleIdentifier', 'CFBundleShortVersionString', 'CFBundleVersion', 'CFBundleName']);
    return {
      id: pl?.CFBundleIdentifier ?? null,
      version: String(pl?.CFBundleShortVersionString ?? pl?.CFBundleVersion ?? ''),
      name: pl?.CFBundleName ?? path.basename(appPath, '.app'),
    };
  }, 300_000);
}

// ---------------------------------------------------------------------------
// Code signing
// ---------------------------------------------------------------------------

/**
 * @typedef {Object} SignInfo
 * @property {boolean} exists
 * @property {boolean|null} signed   null = could not tell
 * @property {boolean} adhoc
 * @property {boolean} apple         platform binary signed by Apple
 * @property {boolean} appStore
 * @property {string[]} authority
 * @property {string|null} teamId
 * @property {string|null} identifier
 * @property {boolean} stapled       notarization ticket stapled
 * @property {string|null} signer    human readable: "Apple", "Developer ID: Slack (BQR82RBBHL)", "ad-hoc", "unsigned"
 */

/** @returns {Promise<SignInfo>} */
export function codesignInfo(p) {
  return memo(`codesign:${p}`, async () => {
    /** @type {SignInfo} */
    const info = { exists: true, signed: null, adhoc: false, apple: false, appStore: false, authority: [], teamId: null, identifier: null, stapled: false, signer: null };
    try { await fs.access(p); } catch { info.exists = false; return info; }
    const r = await sys('/usr/bin/codesign', ['-dvvv', '--', p], { timeoutMs: 10_000 });
    const t = r.stderr + r.stdout;
    if (/not signed at all/i.test(t)) { info.signed = false; info.signer = 'unsigned'; return info; }
    if (r.code !== 0 && !/Identifier=/.test(t)) return info; // unreadable / not code
    info.signed = true;
    for (const line of t.split('\n')) {
      let m;
      if ((m = /^Authority=(.+)$/.exec(line))) info.authority.push(m[1].trim());
      else if ((m = /^TeamIdentifier=(.+)$/.exec(line))) info.teamId = m[1].trim() === 'not set' ? null : m[1].trim();
      else if ((m = /^Identifier=(.+)$/.exec(line))) info.identifier = m[1].trim();
      else if (/^Signature=adhoc/.test(line)) info.adhoc = true;
      else if (/^Notarization Ticket=stapled/.test(line)) info.stapled = true;
    }
    const a0 = info.authority[0] || '';
    info.apple = a0 === 'Software Signing' || (a0 === 'Apple Mac OS Application Signing' && /^com\.apple\./.test(info.identifier || ''));
    info.appStore = a0 === 'Apple Mac OS Application Signing';
    info.signer = info.adhoc ? 'ad-hoc' : info.apple ? 'Apple' : info.appStore ? `App Store${info.teamId ? ` (${info.teamId})` : ''}`
      : a0 ? a0.replace(/^Developer ID Application: /, 'Developer ID: ') : info.teamId ? `team ${info.teamId}` : 'signed';
    return info;
  }, 300_000);
}

/**
 * Gatekeeper assessment. Can be slow for big bundles (deep verification), so callers cap it.
 * @returns {Promise<{accepted: boolean|null, source: string|null, origin: string|null}>}
 */
export function spctlAssess(p, type = 'execute') {
  return memo(`spctl:${type}:${p}`, async () => {
    const r = await sys('/usr/sbin/spctl', ['-a', '-vv', '-t', type, '--', p], { timeoutMs: 12_000 });
    if (r.timedOut) return { accepted: null, source: null, origin: null };
    const t = r.stderr + r.stdout;
    const accepted = /: accepted/.test(t) ? true : /: rejected/.test(t) ? false : null;
    return { accepted, source: /source=(.+)/.exec(t)?.[1]?.trim() ?? null, origin: /origin=(.+)/.exec(t)?.[1]?.trim() ?? null };
  }, 300_000);
}

/** Downloaded and never approved: carries com.apple.quarantine without the user-approved flag. */
export function isQuarantined(p) {
  return memo(`quarantine:${p}`, async () => {
    const r = await sys('/usr/bin/xattr', ['-p', 'com.apple.quarantine', p], { timeoutMs: 4000 });
    if (r.code !== 0) return false;
    // "<flags hex>;<time>;<agent>;<uuid>". 0x0040 (QTN_FLAG_USER_APPROVED) = it already passed the
    // first-launch Gatekeeper check and the person opened it, so the leftover attribute means nothing.
    const flags = parseInt(r.stdout.trim().split(';')[0], 16);
    return !(Number.isFinite(flags) && (flags & 0x40));
  }, 300_000);
}

// ---------------------------------------------------------------------------
// launchd, listeners, processes
// ---------------------------------------------------------------------------

/** Parse the `services = { ... }` block of `launchctl print <domain>` -> [{label, pid}] */
function parseServices(text) {
  const out = [];
  const lines = text.split('\n');
  let inServices = false;
  for (const line of lines) {
    if (/^\tservices = \{/.test(line)) { inServices = true; continue; }
    if (inServices && /^\t\}/.test(line)) break;
    if (!inServices) continue;
    const m = /^\t\t\s*(\d+|-)\s+(\S+)\s+(\S+)\s*$/.exec(line);
    if (m) out.push({ label: m[3], pid: m[1] === '-' ? 0 : Number(m[1]) });
  }
  return out;
}

function parseDisabled(text) {
  /** @type {Map<string,string>} */
  const map = new Map();
  const m = /disabled services = \{([\s\S]*?)\n\t\}/.exec(text);
  const body = m ? m[1] : text;
  for (const line of body.split('\n')) {
    const x = /"([^"]+)"\s*=>\s*(enabled|disabled|true|false)/.exec(line);
    if (x) map.set(x[1], x[2] === 'true' ? 'disabled' : x[2] === 'false' ? 'enabled' : x[2]);
  }
  return map;
}

/** @returns {Promise<{services: {label: string, pid: number}[], disabled: Map<string,string>, ok: boolean}>} */
export function launchdDomain(domain) {
  return memo(`launchd:${domain}`, async () => {
    const r = await sys('/bin/launchctl', ['print', domain], { timeoutMs: 8000 });
    if (r.code !== 0) return { services: [], disabled: new Map(), ok: false };
    return { services: parseServices(r.stdout), disabled: parseDisabled(r.stdout), ok: true };
  }, 60_000);
}

export const guiDomain = () => `gui/${process.getuid?.() ?? 501}`;

/**
 * `launchctl print <domain>/<label>` -> {path, program, type, state, managedBy, programId, programMode, parentBundleId}.
 * SMAppService helpers are `type = Submitted`, `managed_by = com.apple.xpc.ServiceManagement`, and name their
 * program relative to the app that registered them: `program identifier = <bundle id> (mode: 1)` or `<path> (mode: 2)`.
 */
export function launchdService(domain, label) {
  return memo(`launchd-svc:${domain}/${label}`, async () => {
    const r = await sys('/bin/launchctl', ['print', `${domain}/${label}`], { timeoutMs: 5000 });
    if (r.code !== 0) return null;
    const get = (k) => new RegExp(`^\\t${k} = (.+)$`, 'm').exec(r.stdout)?.[1]?.trim() ?? null;
    const pid = /^(.+?) \(mode: (\d+)\)$/.exec(get('program identifier') || '');
    return {
      path: get('path'), program: get('program'), type: get('type'), state: get('state'), managedBy: get('managed_by'),
      programId: pid ? pid[1] : null, programMode: pid ? Number(pid[2]) : null, parentBundleId: get('parent bundle identifier'),
    };
  }, 60_000);
}

/**
 * Path of the app with this bundle id: Spotlight first, then /Applications and ~/Applications (one folder
 * deep too), because Spotlight is often off, still indexing, or blind to some folders. null when not found.
 */
export function findAppByBundleId(id, home = os.homedir()) {
  if (typeof id !== 'string' || !/^[A-Za-z0-9._-]{1,200}$/.test(id)) return Promise.resolve(null);
  return memo(`app-by-id:${home}:${id}`, async () => {
    const r = await sys('/usr/bin/mdfind', [`kMDItemCFBundleIdentifier == '${id}'`], { timeoutMs: 4000 });
    for (const p of r.stdout.split('\n').filter((l) => l.endsWith('.app')).slice(0, 10)) {
      if ((await appInfo(p)).id === id) return p;
    }
    for (const dir of ['/Applications', path.join(home, 'Applications')]) {
      for (const e of await listDir(dir)) {
        if (!e.isDirectory() || e.name.startsWith('.')) continue;
        const p = path.join(dir, e.name);
        const apps = e.name.endsWith('.app') ? [p] : (await listDir(p)).filter((x) => x.isDirectory() && x.name.endsWith('.app')).map((x) => path.join(p, x.name));
        for (const a of apps) if ((await appInfo(a)).id === id) return a;
      }
    }
    return null;
  }, 300_000);
}

/**
 * Is a launchd sharing service turned on? Loaded in the system domain, or explicitly enabled.
 * @returns {Promise<boolean|null>} null = could not read launchd
 */
export async function systemServiceOn(label) {
  const d = await launchdDomain('system');
  if (!d.ok) return null;
  if (d.services.some((s) => s.label === label)) return true;
  return d.disabled.get(label) === 'enabled';
}

const LOOPBACK_RE = /^(127\.\d+\.\d+\.\d+|\[::1\]|::1|localhost|\[::ffff:127\.0\.0\.1\]):\d+$/;

/**
 * Listening sockets visible to this user (lsof without root only sees your own processes).
 * @returns {Promise<(import('../../core/types.js').Listener & {proto: 'tcp'|'udp', port: number})[]>}
 */
export function listeners({ udp = true } = {}) {
  return memo(`listeners:${udp}`, async () => {
    const parse = (text, proto) => {
      const out = [];
      let pid = 0, cmd = '';
      for (const line of text.split('\n')) {
        if (!line) continue;
        const tag = line[0], val = line.slice(1);
        if (tag === 'p') pid = Number(val);
        else if (tag === 'c') cmd = val;
        else if (tag === 'n') {
          if (val.includes('->')) continue;          // connected socket, not a listener
          if (proto === 'udp' && val === '*:*') continue;
          const port = Number(/:(\d+)$/.exec(val)?.[1] ?? NaN);
          if (!Number.isFinite(port)) continue;
          out.push({ process: cmd, pid, address: val, exposed: !LOOPBACK_RE.test(val), proto, port });
        }
      }
      return out;
    };
    const tcp = await sys('/usr/sbin/lsof', ['-nP', '-iTCP', '-sTCP:LISTEN', '-F', 'pcn'], { timeoutMs: 10_000 });
    let list = parse(tcp.stdout, 'tcp');
    if (udp) {
      const u = await sys('/usr/sbin/lsof', ['-nP', '-iUDP', '-F', 'pcn'], { timeoutMs: 10_000 });
      list = list.concat(parse(u.stdout, 'udp'));
    }
    const seen = new Set();
    return list.filter((l) => { const k = `${l.proto}|${l.pid}|${l.address}`; if (seen.has(k)) return false; seen.add(k); return true; });
  }, 30_000);
}

/** Running processes: [{pid, comm}] where comm is the full executable path when available. */
export function processes() {
  return memo('ps', async () => {
    const r = await sys('/bin/ps', ['-axo', 'pid=,comm='], { timeoutMs: 6000 });
    return r.stdout.split('\n').map((l) => /^\s*(\d+)\s+(.+)$/.exec(l)).filter(Boolean).map((m) => ({ pid: Number(m[1]), comm: m[2].trim() }));
  }, 30_000);
}

// ---------------------------------------------------------------------------
// Secrets inside free text (shell history, rc files, crontab, plist args)
// ---------------------------------------------------------------------------

/** Known token formats. `g` flag required (used with matchAll). */
export const KNOWN_TOKENS = [
  { id: 'aws-access-key', title: 'AWS access key', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  { id: 'github-token', title: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b/g },
  { id: 'gitlab-token', title: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: 'slack-token', title: 'Slack token', re: /\bxox[abposre]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'slack-webhook', title: 'Slack webhook', re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g },
  { id: 'anthropic-key', title: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: 'openai-key', title: 'OpenAI-style API key', re: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
  { id: 'stripe-key', title: 'Stripe secret key', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g },
  { id: 'google-api-key', title: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'google-oauth', title: 'Google OAuth token', re: /\bya29\.[0-9A-Za-z_-]{20,}/g },
  { id: 'npm-token', title: 'npm token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'pypi-token', title: 'PyPI token', re: /\bpypi-[A-Za-z0-9_-]{50,}/g },
  { id: 'huggingface-token', title: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { id: 'sendgrid-key', title: 'SendGrid key', re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { id: 'groq-key', title: 'Groq key', re: /\bgsk_[A-Za-z0-9]{40,}\b/g },
  { id: 'jwt', title: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  { id: 'private-key', title: 'private key', re: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g },
];

/** Value looks like a reference, not a literal: $VAR, ${VAR}, $(cmd), `cmd`, op://, keychain:// ... */
export function isReference(v) {
  const s = String(v ?? '').trim().replace(/^['"]|['"]$/g, '');
  return /^\$[{(A-Za-z_]/.test(s) || /^`/.test(s) || /^(op|keychain|vault|secret|env|aws-sm|gcp-sm|doppler):\/\//i.test(s) || /^<[^>]+>$/.test(s) || /^%[A-Z_]+%$/.test(s);
}

function looksSecretValue(v) {
  if (!v || v.length < 8 || isPlaceholder(v) || isReference(v)) return false;
  if (/^(true|false|yes|no|on|off|null|none|\d+)$/i.test(v)) return false;
  if (/^[./~]|^https?:\/\/[^@]*$/.test(v)) return false;              // paths, plain URLs
  return true;
}

/**
 * Find secret-looking substrings in one line of text.
 * @param {string} line
 * @returns {{rule: string, title: string, value: string, index: number}[]}
 */
export function findLineSecrets(line) {
  /** @type {{rule: string, title: string, value: string, index: number}[]} */
  const hits = [];
  const add = (rule, title, value, index) => {
    value = String(value ?? '').replace(/^['"]|['"]$/g, '');
    if (!value || value.length < 6) return;
    if (hits.some((h) => h.value === value || (index >= h.index && index < h.index + h.value.length && h.value.includes(value)))) return;
    hits.push({ rule, title, value, index });
  };
  for (const t of KNOWN_TOKENS) {
    if (t.id === 'private-key') continue;
    for (const m of line.matchAll(t.re)) add(t.id, t.title, m[0], m.index);
  }
  let m;
  // Authorization headers
  const authRe = /Authorization\s*:\s*(?:Bearer|Basic|token|Token|Bot)\s+([^\s'"\\]+)/gi;
  while ((m = authRe.exec(line))) if (looksSecretValue(m[1])) add('auth-header', 'Authorization header', m[1], m.index + m[0].lastIndexOf(m[1]));
  // NAME=value with a secret-ish name (export FOO_TOKEN=..., PGPASSWORD=..., set -x FOO_KEY ...)
  const assignRe = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]+)/g;
  while ((m = assignRe.exec(line))) {
    const name = m[1], raw = m[2], val = raw.replace(/^['"]|['"]$/g, '');
    if (SECRETISH_NAME_RE.test(name) && !/(_PATH|_FILE|_URL_PATH|_DIR|_HOST|_PORT|_REGION|_USER(NAME)?|_ID|_TYPE|_MODE)$/i.test(name) && looksSecretValue(val)) {
      add('secret-assignment', `${name} value`, val, m.index + m[0].lastIndexOf(raw));
    }
  }
  const fishRe = /\bset\s+(?:-[a-zA-Z]+\s+)*([A-Za-z_][A-Za-z0-9_]*)\s+("[^"]*"|'[^']*'|\S+)/g;
  while ((m = fishRe.exec(line))) if (SECRETISH_NAME_RE.test(m[1]) && looksSecretValue(m[2].replace(/^['"]|['"]$/g, ''))) add('secret-assignment', `${m[1]} value`, m[2], m.index + m[0].lastIndexOf(m[2]));
  // mysql -pSECRET / --password=SECRET / --token SECRET
  const mysqlRe = /\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^\n|;]*?\s-p(?!\s)([^\s'"]+|'[^']+'|"[^"]+")/g;
  while ((m = mysqlRe.exec(line))) if (m[1].length >= 4 && !isReference(m[1])) add('mysql-password', 'MySQL password', m[1], m.index + m[0].lastIndexOf(m[1]));
  const flagRe = /--(?:password|passwd|token|api-key|apikey|secret|access-token|auth-token)(?:=|\s+)("[^"]+"|'[^']+'|[^\s'"]+)/gi;
  while ((m = flagRe.exec(line))) if (looksSecretValue(m[1].replace(/^['"]|['"]$/g, ''))) add('cli-flag', 'password/token flag', m[1], m.index + m[0].lastIndexOf(m[1]));
  // curl -u user:pass
  const curlRe = /\bcurl\b[^\n]*?\s(?:-u|--user)\s+['"]?([^\s:'"]+):([^\s'"@]+)/g;
  while ((m = curlRe.exec(line))) if (m[2].length >= 4 && !isReference(m[2])) add('curl-basic-auth', 'curl -u password', m[2], m.index + m[0].lastIndexOf(m[2]));
  // scheme://user:pass@host
  const urlRe = /\b[a-z][a-z0-9+.-]*:\/\/([^\s:/@'"]+):([^\s@/'"]+)@[^\s'"]+/gi;
  while ((m = urlRe.exec(line))) if (m[2].length >= 4 && !isPlaceholder(m[2]) && !isReference(m[2])) add('url-credentials', 'password in URL', m[2], m.index + m[0].indexOf(':' + m[2] + '@') + 1);
  return hits.sort((a, b) => a.index - b.index);
}

/** Long, high-entropy tokens (catch-all for masking only, never a finding on its own). */
const ENTROPY_TOKEN_RE = /[A-Za-z0-9_+/=-]{24,}/g;

/**
 * Make a line safe to show: every secret-looking value is replaced by its redact() preview
 * (and registered with the leak guard), then the line is truncated.
 * @param {string} line @param {(raw: string) => void} [register] @param {number} [max]
 */
export function maskLine(line, register = () => {}, max = 140) {
  let s = String(line ?? '');
  const hits = findLineSecrets(s);
  for (const h of hits) register(h.value);
  // Replace longest first so substrings don't break replacement.
  for (const v of [...new Set(hits.map((h) => h.value))].sort((a, b) => b.length - a.length)) s = s.split(v).join(redact(v));
  s = s.replace(ENTROPY_TOKEN_RE, (tok) => {
    if (!/[A-Za-z]/.test(tok) || !/\d/.test(tok)) return tok;          // words, identifiers
    if (/^\/?[\w.-]+(\/[\w.-]+)+$/.test(tok) && entropy(tok) < 4.5) return tok; // paths
    if (entropy(tok) < 3.8) return tok;
    register(tok);
    return redact(tok);
  });
  s = s.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, '');
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

/** Characters 0..max of a command for display, masked. */
export function safeCommand(argv, register, max = 160) {
  return maskLine((argv || []).map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(' '), register, max);
}

/** Strip // and /* *\/ comments and trailing commas from JSONC (VS Code settings). */
export function parseJSONC(text) {
  if (text == null) return null;
  let out = '', i = 0, inStr = false;
  while (i < text.length) {
    const c = text[i], n = text[i + 1];
    if (inStr) {
      out += c;
      if (c === '\\') { out += n ?? ''; i += 2; continue; }
      if (c === '"') inStr = false;
      i++; continue;
    }
    if (c === '"') { inStr = true; out += c; i++; continue; }
    if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (c === '/' && n === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++; i += 2; continue; }
    out += c; i++;
  }
  out = out.replace(/,(\s*[}\]])/g, '$1');
  try { return JSON.parse(out); } catch { return null; }
}

export { redact, entropy, isPlaceholder, SECRETISH_NAME_RE };
