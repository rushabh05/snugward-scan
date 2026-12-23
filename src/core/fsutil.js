import { promises as fs, constants as FS } from 'node:fs';
import path from 'node:path';
import { git } from './exec.js';

/** Directories never worth descending into. */
export const SKIP_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', 'dist', 'build', 'out', '.next', '.nuxt', '.svelte-kit', '.turbo',
  '.vercel', '.netlify', '.cache', '.parcel-cache', 'coverage', '.nyc_output', 'venv', '.venv', 'env',
  '__pycache__', '.mypy_cache', '.pytest_cache', '.ruff_cache', '.tox', 'site-packages', 'Pods',
  'DerivedData', '.build', '.swiftpm', '.dart_tool', '.gradle', '.idea', 'target', 'vendor', 'bower_components',
  '.expo', '.terraform', '.serverless', '.angular', 'tmp', '.tmp', '.DS_Store', '.next-build-check',
]);

/** Path segments that mark a duplicate checkout (agent worktrees) we scan once at most. */
export const DUPLICATE_TREE_RE = /(^|\/)\.claude\/worktrees(\/|$)|(^|\/)\.git\/worktrees(\/|$)/;

/**
 * Windows folders that never hold projects and are huge or private (lower-case; Windows names are
 * case-insensitive). AppData holds app caches and browser profiles; the rest are system folders that
 * show up when a whole drive or the user folder is scanned.
 */
export const WIN_SKIP_DIRS = new Set(['appdata', 'application data', 'local settings', '$recycle.bin', 'system volume information',
  'windows', 'program files', 'program files (x86)', 'programdata', 'recovery', 'perflogs', 'config.msi', '$winreagent',
  '$windows.~bt', '$windows.~ws', 'onedrivetemp', 'msocache', 'windows.old']);

/** Forward slashes, for matching path patterns written with "/" on every OS. */
export const slashed = (p) => String(p).replace(/\\/g, '/');

/**
 * What a directory entry really is, without following it.
 * Windows reports every reparse point as a link in readdir(): real symlinks and junctions, but also
 * OneDrive / cloud-only placeholders and other reparse points. lstat() tells them apart without
 * touching the cloud: symlinks and junctions stay 'link' (never followed), placeholder folders are
 * plain 'dir', and placeholder files are 'cloud' (reading one would download it, so walk() skips them).
 * @param {string} dir @param {import('node:fs').Dirent} ent @param {string} [platform]
 * @returns {Promise<'dir'|'file'|'link'|'cloud'|'other'>}
 */
export async function entryKind(dir, ent, platform = process.platform) {
  if (ent.isSymbolicLink()) {
    if (platform !== 'win32') return 'link';
    const st = await lstat(path.join(dir, ent.name));
    if (!st || st.isSymbolicLink()) return 'link';
    return st.isDirectory() ? 'dir' : st.isFile() ? 'cloud' : 'other';
  }
  return ent.isDirectory() ? 'dir' : ent.isFile() ? 'file' : 'other';
}

/** A folder name to skip while looking for projects or files on this platform. */
export function skipDirName(name, platform = process.platform) {
  return SKIP_DIRS.has(name) || (platform === 'win32' && WIN_SKIP_DIRS.has(name.toLowerCase()));
}

const BINARY_EXT = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'icns', 'pdf', 'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar',
  'dmg', 'pkg', 'app', 'exe', 'dll', 'so', 'dylib', 'a', 'o', 'class', 'jar', 'war', 'woff', 'woff2', 'ttf', 'otf', 'eot',
  'mp3', 'mp4', 'mov', 'avi', 'mkv', 'wav', 'flac', 'ogg', 'webm', 'psd', 'sketch', 'fig', 'bin', 'dat', 'db', 'sqlite',
  'sqlite3', 'wasm', 'pyc', 'pyo', 'node', 'lockb', 'car', 'nib', 'mlmodel', 'onnx', 'pt', 'pth', 'h5', 'parquet', 'heic']);

export function isBinaryPath(p) {
  const ext = p.toLowerCase().split('.').pop();
  return BINARY_EXT.has(ext);
}

export async function exists(p) { try { await fs.access(p, FS.F_OK); return true; } catch { return false; } }
export async function stat(p) { try { return await fs.stat(p); } catch { return null; } }
export async function lstat(p) { try { return await fs.lstat(p); } catch { return null; } }

/**
 * Does opening `p` lead off this machine? A link (or a chain of links) to \\server\share or //server/share
 * makes Windows sign in to that server with the user's NTLM hash as soon as the file is opened, or
 * even stat()ed, and a cloned repo can carry such a link. Only lstat and readlink are used: they
 * never follow the link. Chains longer than 8 count as leaving.
 * @param {string} p
 */
export async function linkLeavesMachine(p) {
  let cur = p;
  for (let hop = 0; hop < 8; hop++) {
    let st, t;
    try { st = await fs.lstat(cur); } catch { return false; }
    if (!st.isSymbolicLink()) return false;
    try { t = await fs.readlink(cur); } catch { return false; }
    if (/^[\\/]{2}/.test(t) || /^UNC[\\/]/i.test(t)) return true;
    cur = path.resolve(path.dirname(cur), t);
  }
  return true;
}

/** Read a text file, capped. Returns null for missing, unreadable, binary or too-large files. */
export async function readText(p, maxBytes = 1024 * 1024) {
  try {
    if (await linkLeavesMachine(p)) return null;
    const st = await fs.stat(p);
    if (!st.isFile() || st.size > maxBytes) return null;
    const buf = await fs.readFile(p);
    if (buf.includes(0)) return null; // binary
    return buf.toString('utf8');
  } catch { return null; }
}

export async function readJSON(p, maxBytes = 4 * 1024 * 1024) {
  const t = await readText(p, maxBytes);
  if (t == null) return null;
  try { return JSON.parse(t); } catch { return null; }
}

export async function listDir(p) { try { return await fs.readdir(p, { withFileTypes: true }); } catch { return []; } }

/** File mode as octal string, e.g. "644". */
export async function modeOf(p) {
  const st = await stat(p);
  return st ? (st.mode & 0o777).toString(8) : null;
}

/**
 * Walk a directory tree yielding RELATIVE file paths. Skips SKIP_DIRS, symlinks and duplicate trees.
 * @param {string} root
 * @param {{maxFiles?: number, maxDepth?: number, includeHidden?: boolean}} [opts]
 */
export async function walk(root, opts = {}) {
  const { maxFiles = 50000, maxDepth = 12, platform = process.platform } = opts;
  const outFiles = [];
  async function rec(dir, rel, depth) {
    if (outFiles.length >= maxFiles || depth > maxDepth) return;
    for (const ent of await listDir(dir)) {
      if (outFiles.length >= maxFiles) return;
      const r = rel ? `${rel}/${ent.name}` : ent.name;
      const kind = await entryKind(dir, ent, platform);
      if (kind === 'dir') {
        if (skipDirName(ent.name, platform) || DUPLICATE_TREE_RE.test(r + '/')) continue;
        await rec(path.join(dir, ent.name), r, depth + 1);
      } else if (kind === 'file') {
        outFiles.push(r);
      }
    }
  }
  await rec(root, '', 0);
  return outFiles;
}

const fileListCache = new Map();
/**
 * Files of a project worth scanning (relative paths). For git repos: tracked + untracked-not-ignored
 * (respects .gitignore) PLUS ignored .env-style files (Env Doctor needs them). Otherwise a filtered walk.
 * Binary and huge files are excluded. Cached per project path for one scan.
 * `shallow` lists only the files directly in the folder (snugward-scan uses it for a folder that holds projects).
 * @param {{path: string, isGit: boolean, shallow?: boolean}} project
 */
export async function projectFiles(project) {
  if (fileListCache.has(project.path)) return fileListCache.get(project.path);
  let files = [];
  if (project.isGit) {
    const r = await git(['-C', project.path, 'ls-files', '-co', '--exclude-standard', '-z'], { timeoutMs: 30000 });
    if (r.code === 0) files = r.stdout.split('\0').filter(Boolean);
    const ig = await git(['-C', project.path, 'ls-files', '-o', '-i', '--exclude-standard', '-z'], { timeoutMs: 30000 });
    if (ig.code === 0) {
      for (const f of ig.stdout.split('\0')) {
        if (f && /(^|\/)\.env(\.[\w.-]+)?$|\.env$/.test(f) && !/(^|\/)node_modules\//.test(f)) files.push(f);
      }
    }
    if (r.code !== 0) files = await walk(project.path);
  } else {
    files = await walk(project.path, project.shallow ? { maxDepth: 0 } : {});
  }
  files = [...new Set(files)].filter((f) => !isBinaryPath(f) && !DUPLICATE_TREE_RE.test(f) &&
    !f.split('/').some((seg) => SKIP_DIRS.has(seg)));
  fileListCache.set(project.path, files);
  return files;
}

export function clearFileCache() { fileListCache.clear(); }

/** Is `rel` ignored by git in `repo`? */
export async function gitIgnored(repo, rel) {
  const r = await git(['-C', repo, 'check-ignore', '-q', '--', rel], { timeoutMs: 5000 });
  return r.code === 0;
}

/** Is `rel` tracked by git in `repo`? */
export async function gitTracked(repo, rel) {
  const r = await git(['-C', repo, 'ls-files', '--error-unmatch', '--', rel], { timeoutMs: 5000 });
  return r.code === 0;
}

/** 1-based line number of a string offset. */
export function lineOf(text, index) {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

export function expandHome(p, home) { return p.startsWith('~') ? path.join(home, p.slice(1)) : p; }
