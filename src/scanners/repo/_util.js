// Shared helpers for the per-project scanners. Not part of src/core: these are
// conveniences the repo scanners agree on (finding builder, cached reads,
// tracked-file set, JSONC + .gitignore parsing, comment detection).
import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { findingId } from '../../core/ids.js';
import { git } from '../../core/exec.js';
import { compileGlob } from '../../core/glob.js';
import { linkLeavesMachine } from '../../core/fsutil.js';

export const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

/** One step (or more) less severe. */
export function lowerSeverity(sev, steps = 1) {
  const i = SEV_ORDER.indexOf(sev);
  return SEV_ORDER[Math.min(SEV_ORDER.length - 1, (i < 0 ? 2 : i) + steps)];
}

/** The more severe of two severities. */
export function maxSeverity(a, b) {
  return SEV_ORDER.indexOf(a) <= SEV_ORDER.indexOf(b) ? a : b;
}

/**
 * Build a Finding that follows src/core/types.js. Ids never include line numbers.
 * @param {import('../../core/types.js').Project} project
 * @param {{ruleId: string, title: string, category: import('../../core/types.js').Category,
 *   severity: import('../../core/types.js').Severity, confidence?: import('../../core/types.js').Confidence,
 *   file?: string, line?: number, detail?: string, evidence?: string, fingerprint?: string, idExtra?: string, idFile?: string,
 *   why: string, steps: string[], action?: import('../../core/types.js').FixAction, tags?: string[]}} o
 * @returns {import('../../core/types.js').Finding}
 */
export function makeFinding(project, o) {
  /** @type {import('../../core/types.js').Location} */
  const location = {};
  if (o.file) location.file = o.file;
  if (o.line) location.line = o.line;
  if (o.detail) location.detail = o.detail;
  /** @type {import('../../core/types.js').Finding} */
  const f = {
    id: findingId(o.ruleId, project.path, { file: o.idFile ?? o.file, detail: o.detail }, o.idExtra ?? o.fingerprint ?? ''),
    ruleId: o.ruleId,
    title: o.title,
    category: o.category,
    severity: o.severity,
    confidence: o.confidence ?? 'likely',
    target: project.path,
    project: project.name,
  };
  if (Object.keys(location).length) f.location = location;
  if (o.evidence) f.evidence = o.evidence;
  if (o.fingerprint) f.fingerprint = o.fingerprint;
  f.why = o.why;
  f.fix = { steps: o.steps ?? [] };
  if (o.action) f.fix.action = o.action;
  if (o.tags && o.tags.length) f.tags = [...new Set(o.tags)];
  return f;
}

// ---------------------------------------------------------------------------
// Cached file reads (several scanners read the same files). Keyed by absolute
// path and validated by mtime+size, so a long-running server never serves stale text.
const textCache = new Map();
let cacheChars = 0;
const CACHE_MAX_CHARS = 64 * 1024 * 1024;

/**
 * Read a project file as text (null if missing, binary or over maxBytes).
 * @param {{path: string}} project @param {string} rel @param {number} [maxBytes]
 */
export async function fileText(project, rel, maxBytes = 1024 * 1024) {
  return readCached(path.join(project.path, rel), maxBytes);
}

/** Same as fileText for an absolute path. */
export async function readCached(abs, maxBytes = 1024 * 1024) {
  let st;
  if (await linkLeavesMachine(abs)) return null; // a repo link to \\server\share: opening it leaks the NTLM hash
  try { st = await fs.stat(abs); } catch { return null; }
  if (!st.isFile() || st.size > maxBytes) return null;
  const hit = textCache.get(abs);
  if (hit && hit.mtime === st.mtimeMs && hit.size === st.size) return hit.text;
  let text = null;
  try {
    const buf = await fs.readFile(abs);
    text = buf.includes(0) ? null : buf.toString('utf8');
  } catch { text = null; }
  if (hit) { textCache.delete(abs); cacheChars -= hit.text ? hit.text.length : 0; }
  textCache.set(abs, { mtime: st.mtimeMs, size: st.size, text });
  cacheChars += text ? text.length : 0;
  while (cacheChars > CACHE_MAX_CHARS && textCache.size) {
    const [k, v] = textCache.entries().next().value;
    textCache.delete(k);
    cacheChars -= v.text ? v.text.length : 0;
  }
  return text;
}

// ---------------------------------------------------------------------------
// git helpers (one spawn per project, briefly cached)
const trackedCache = new Map();
const TRACKED_TTL_MS = 20000;

/**
 * Set of files tracked by git (paths relative to project.path). Empty for non-git projects.
 * @param {{path: string, isGit: boolean}} project @returns {Promise<Set<string>>}
 */
export async function trackedFiles(project) {
  if (!project.isGit) return new Set();
  const hit = trackedCache.get(project.path);
  if (hit && Date.now() - hit.at < TRACKED_TTL_MS) return hit.set;
  const r = await git(['-C', project.path, 'ls-files', '-z'], { timeoutMs: 30000 });
  const set = new Set(r.code === 0 ? r.stdout.split('\0').filter(Boolean) : []);
  trackedCache.set(project.path, { at: Date.now(), set });
  return set;
}

const toplevelCache = new Map();
/** Absolute repo root for a git project (falls back to project.path). */
export async function gitToplevel(project) {
  if (!project.isGit) return project.path;
  if (toplevelCache.has(project.path)) return toplevelCache.get(project.path);
  const r = await git(['-C', project.path, 'rev-parse', '--show-toplevel'], { timeoutMs: 5000 });
  const top = r.code === 0 && r.stdout.trim() ? r.stdout.trim() : project.path;
  toplevelCache.set(project.path, top);
  return top;
}

/**
 * Which of `rels` are ignored by git (one spawn). Paths relative to project.path.
 * @param {{path: string, isGit: boolean}} project @param {string[]} rels @returns {Promise<Set<string>>}
 */
export async function gitIgnoredSet(project, rels) {
  if (!project.isGit || !rels.length) return new Set();
  const r = await git(['-C', project.path, 'check-ignore', '--no-index', '-z', '--stdin'],
    { timeoutMs: 10000, input: rels.join('\0') + '\0' });
  // check-ignore -z with --stdin reads NUL-separated paths only when -z is given
  return new Set(r.stdout.split('\0').filter(Boolean));
}

// ---------------------------------------------------------------------------
// parsing helpers

/** Parse JSON that may contain // and /* comments and trailing commas (VS Code style). */
export function parseJSONC(text) {
  if (text == null) return null;
  try { return JSON.parse(text); } catch { /* fall through */ }
  let out = '';
  let inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const n = text[i + 1];
    if (inStr) {
      out += c;
      if (c === '\\') { out += n ?? ''; i++; } else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (c === '/' && n === '*') { const e = text.indexOf('*/', i + 2); i = e === -1 ? text.length : e + 1; continue; }
    out += c;
  }
  out = out.replace(/,(\s*[}\]])/g, '$1');
  try { return JSON.parse(out); } catch { return null; }
}

/**
 * Compile .gitignore (or .dockerignore with anchorAll) text into a matcher for paths
 * relative to the file's directory. Handles negation, dir-only, anchoring, * ** ?.
 * @param {string} text @param {{anchorAll?: boolean}} [opts]
 * @returns {(rel: string) => boolean}
 */
export function compileIgnore(text, opts = {}) {
  const rules = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    let line = raw.replace(/\s+$/, '');
    if (!line || line.startsWith('#')) continue;
    let neg = false;
    if (line.startsWith('!')) { neg = true; line = line.slice(1); }
    if (line.startsWith('\\')) line = line.slice(1);
    let dirOnly = false;
    if (line.endsWith('/')) { dirOnly = true; line = line.slice(0, -1); }
    if (opts.anchorAll && line.startsWith('./')) line = line.slice(2);
    const anchored = opts.anchorAll || line.includes('/');
    if (line.startsWith('/')) line = line.slice(1);
    if (!line) continue;
    // compileGlob, never a RegExp: these patterns come from the scanned repo (see src/core/glob.js)
    rules.push({ neg, dirOnly, anchored, match: compileGlob(line) });
  }
  return (rel) => {
    const parts = rel.split('/');
    for (let i = 1; i <= parts.length; i++) {
      const sub = parts.slice(0, i).join('/');
      const isDir = i < parts.length;
      let st = null;
      for (const r of rules) {
        if (r.dirOnly && !isDir) continue;
        if (r.match(r.anchored ? sub : parts[i - 1])) st = !r.neg;
      }
      if (isDir && st === true) return true;
      if (!isDir) return st === true;
    }
    return false;
  };
}

// ---------------------------------------------------------------------------
// file classification

export const CODE_EXT = new Set(['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'mts', 'cts', 'vue', 'svelte', 'astro',
  'py', 'go', 'rs', 'swift', 'dart', 'rb', 'php', 'kt', 'kts', 'java', 'scala', 'cs', 'm', 'mm', 'c', 'cc', 'cpp', 'h', 'ex', 'exs']);
export const JS_EXT = new Set(['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'mts', 'cts', 'vue', 'svelte', 'astro']);
export const DOC_EXT = new Set(['md', 'mdx', 'markdown', 'txt', 'rst', 'adoc', 'csv', 'tsv', 'log', 'html', 'htm']);

export function extOf(rel) {
  const b = path.posix.basename(rel);
  const i = b.lastIndexOf('.');
  return i > 0 ? b.slice(i + 1).toLowerCase() : '';
}
export function baseOf(rel) { return path.posix.basename(rel); }
export function dirOf(rel) { const d = path.posix.dirname(rel); return d === '.' ? '' : d; }

/** Real env file (.env, .env.local, .env.production, x.env …) — not an example/template. */
export function isEnvFile(rel) {
  const b = baseOf(rel);
  if (/(^|\/)(ephemeral|\.dart_tool|node_modules)\//.test(rel)) return false;   // Flutter/tool generated
  return (/^\.env(\.[\w.-]+)?$/.test(b) || /^[\w.-]+\.env$/.test(b)) && !isEnvExample(rel);
}
/** .env.example / .env.sample / .env.template / example.env … */
export function isEnvExample(rel) {
  const b = baseOf(rel);
  return (/^\.env(\.[\w.-]+)?$/.test(b) || /^[\w.-]+\.env$/.test(b) || /^\.env[\w.-]*$/.test(b)) &&
    /(example|sample|template|dist|defaults?|tmpl|tpl)/i.test(b);
}

/** Minified / generated bundle we should not run regex-heavy rules on. */
export function isMinified(rel) { return /[.-]min\.(js|css|mjs)$|\.bundle\.js$|(^|\/)(vendor|vendors)\.[\w-]*\.?js$/.test(rel); }

export const LOCKFILE_RE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|pubspec\.lock|Package\.resolved|mix\.lock|flake\.lock|packages\.lock\.json|gradle\.lockfile|pdm\.lock|deno\.lock)$/;

/** Is this line (trimmed) a comment in most languages we scan? */
export function isCommentLine(line) {
  const t = line.trimStart();
  return t.startsWith('//') || t.startsWith('#') || t.startsWith('/*') || t.startsWith('* ') || t === '*' ||
    t.startsWith('<!--') || t.startsWith('--') || t.startsWith(';');
}

/** Precomputed line starts for fast offset → line lookups. */
export function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return {
    starts,
    /** 1-based line of offset */
    lineAt(off) {
      let lo = 0, hi = starts.length - 1;
      while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= off) lo = mid; else hi = mid - 1; }
      return lo + 1;
    },
    /** text of 1-based line */
    lineText(n) {
      const s = starts[n - 1] ?? 0;
      const e = n < starts.length ? starts[n] - 1 : text.length;
      return text.slice(s, e);
    },
  };
}

/** Truncate a string for evidence (callers must make sure it holds no secret). */
export function clip(s, n = 140) {
  const v = String(s ?? '').replace(/\s+/g, ' ').trim();
  return v.length > n ? v.slice(0, n - 1) + '…' : v;
}

/** Run async fn over items with bounded concurrency. */
export async function pMap(items, fn, concurrency = 8) {
  const out = new Array(items.length);
  let i = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  });
  await Promise.all(workers);
  return out;
}

/** Strip <!-- --> comments (XML / plist / HTML), keeping line count. */
export function stripXmlComments(text) {
  // indexOf, not /<!--[\s\S]*?-->/g: with many unclosed "<!--" that regex rescanned to the end from
  // each one (quadratic; a 256 KB AndroidManifest.xml took 2 s). An unclosed comment is left as it is.
  let out = '', at = 0;
  for (;;) {
    const s = text.indexOf('<!--', at);
    if (s === -1) break;
    const e = text.indexOf('-->', s + 4);
    if (e === -1) break;
    out += text.slice(at, s) + text.slice(s, e + 3).replace(/[^\n]/g, ' ');
    at = e + 3;
  }
  return at === 0 ? text : out + text.slice(at);
}

/** Strip // and /* *\/ comments from C-like text (rules files), keeping strings and line count. */
export function stripCComments(text) {
  let out = '';
  let q = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const n = text[i + 1];
    if (q) { out += c; if (c === '\\') { out += n ?? ''; i++; } else if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; out += c; continue; }
    if (c === '/' && n === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (c === '/' && n === '*') {
      const e = text.indexOf('*/', i + 2);
      const chunk = text.slice(i, e === -1 ? text.length : e + 2);
      out += chunk.replace(/[^\n]/g, ' ');
      i = e === -1 ? text.length : e + 1;
      continue;
    }
    out += c;
  }
  return out;
}

/** Common no-op context for programmatic runs (inspect, tests). */
export function quietContext(over = {}) {
  return {
    home: os.homedir(), online: false, history: false, // HOME is usually unset on Windows
    log: () => {}, registerSecret: () => {}, attach: () => {}, ...over,
  };
}
