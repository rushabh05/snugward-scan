import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { listDir, exists, readJSON, readText, SKIP_DIRS, DUPLICATE_TREE_RE, entryKind, skipDirName, slashed } from './fsutil.js';

const MARKERS = ['.git', 'package.json', 'pyproject.toml', 'requirements.txt', 'go.mod', 'Cargo.toml', 'Package.swift',
  'pubspec.yaml', 'Gemfile', 'composer.json', 'pom.xml', 'build.gradle', 'Dockerfile', 'docker-compose.yml', '.env'];

/** Home-relative folders where people usually keep code, per platform (checked in this order). */
export const DEV_FOLDERS = {
  darwin: ['Projects', 'Developer', 'dev', 'code', 'src', 'workspace', 'repos', 'GitHub'],
  // Visual Studio's default is source\repos; GitHub Desktop's is Documents\GitHub.
  win32: ['source\\repos', 'Projects', 'Documents\\GitHub', 'Documents\\Projects', 'GitHub', 'repos', 'dev', 'code', 'src',
    'workspace', 'Developer', 'git'],
};

/**
 * Default project roots: the usual code folders under the home folder that exist (Windows also looks
 * under a OneDrive-redirected Documents folder). Never the home folder itself.
 * @param {{home?: string, platform?: string, env?: NodeJS.ProcessEnv, isDir?: (p: string) => Promise<boolean>}} [opts]
 * @returns {Promise<string[]>}
 */
export async function defaultProjectRoots({ home = os.homedir(), platform = process.platform, env = process.env, isDir } = {}) {
  const P = platform === 'win32' ? path.win32 : path.posix;
  const check = isDir || (async (p) => { try { return (await fs.stat(p)).isDirectory(); } catch { return false; } });
  const candidates = (DEV_FOLDERS[platform] || DEV_FOLDERS.darwin).map((rel) => P.join(home, rel));
  if (platform === 'win32' && env.OneDrive) candidates.push(P.join(env.OneDrive, 'Documents', 'GitHub'), P.join(env.OneDrive, 'Documents', 'Projects'));
  const out = [];
  const seen = new Set();
  for (const p of candidates) {
    const key = platform === 'win32' ? p.toLowerCase() : p;
    if (seen.has(key) || !(await check(p))) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

/** Same path? Case-insensitive on Windows (its file system is), exact elsewhere. */
export function samePath(a, b, platform = process.platform) {
  if (platform !== 'win32') return a === b;
  const n = (p) => path.win32.normalize(String(p)).replace(/[\\/]+$/, '').toLowerCase();
  return n(a) === n(b);
}

/**
 * Find projects under the given roots. A project is the top-most directory carrying a marker
 * (.git, package.json, ...). We don't descend into a project once found — scanners handle sub-folders
 * (e.g. SQL_online_ide/backend). A root that is itself a project yields just that project.
 * Symlinks and Windows junctions are never followed; on Windows AppData and system folders are skipped.
 * @param {string[]} roots absolute paths
 * @param {{maxDepth?: number, platform?: string}} [opts]
 * @returns {Promise<import('./types.js').Project[]>}
 */
export async function discoverProjects(roots, opts = {}) {
  const { maxDepth = 4, platform = process.platform } = opts;
  /** @type {import('./types.js').Project[]} */
  const projects = [];
  for (const root of roots) {
    const base = path.resolve(root);
    async function rec(dir, depth) {
      const ents = await listDir(dir);
      const names = new Set(ents.map((e) => e.name));
      if (MARKERS.some((m) => names.has(m))) {
        const rel = path.relative(path.dirname(base), dir) || path.basename(dir);
        projects.push(await describe(dir, depth === 0 ? path.basename(dir) : path.relative(base, dir) || rel, platform));
        return;
      }
      if (depth >= maxDepth) return;
      for (const e of ents) {
        if (e.name.startsWith('.') || skipDirName(e.name, platform)) continue;
        if (!e.isDirectory() && !e.isSymbolicLink()) continue;
        if ((await entryKind(dir, e, platform)) !== 'dir') continue;
        const child = path.join(dir, e.name);
        if (DUPLICATE_TREE_RE.test(slashed(child) + '/')) continue;
        await rec(child, depth + 1);
      }
    }
    await rec(base, 0);
  }
  // de-dupe (overlapping roots); Windows paths differ only in case when typed differently
  const seen = new Set();
  const key = (p) => (platform === 'win32' ? p.toLowerCase() : p);
  return projects.filter((p) => (seen.has(key(p.path)) ? false : (seen.add(key(p.path)), true)))
    .sort((a, b) => a.name.localeCompare(b.name));
}

/** @returns {Promise<import('./types.js').Project>} */
async function describe(dir, name, platform = process.platform) {
  const kinds = new Set();
  const has = (f) => exists(path.join(dir, f));
  const isGit = await has('.git');
  const pkg = await readJSON(path.join(dir, 'package.json'));
  if (pkg) {
    kinds.add('node');
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    if (deps.electron) kinds.add('electron');
    if (deps.next) kinds.add('nextjs');
    if (deps.expo || deps['react-native']) kinds.add('expo');
    if (deps.vite) kinds.add('vite');
    if (deps.firebase || deps['firebase-admin']) kinds.add('firebase');
    if (deps['@supabase/supabase-js']) kinds.add('supabase');
  }
  if (await has('pyproject.toml') || await has('requirements.txt') || await has('setup.py')) kinds.add('python');
  if (await has('go.mod')) kinds.add('go');
  if (await has('Cargo.toml')) kinds.add('rust');
  if (await has('Package.swift')) kinds.add('swift');
  if (await has('pubspec.yaml')) kinds.add('flutter');
  if (await has('firebase.json') || await has('firestore.rules')) kinds.add('firebase');
  if (await has('Dockerfile') || await has('docker-compose.yml') || await has('compose.yaml')) kinds.add('docker');
  // shallow look one level down for monorepo parts (backend/, frontend/, apps/*)
  for (const e of await listDir(dir)) {
    if (!e.isDirectory() || SKIP_DIRS.has(e.name) || e.name.startsWith('.')) continue;
    if (platform === 'win32' && skipDirName(e.name, platform)) continue;
    const sub = path.join(dir, e.name);
    const spkg = await readJSON(path.join(sub, 'package.json'));
    if (spkg) {
      kinds.add('node');
      const d = { ...(spkg.dependencies || {}), ...(spkg.devDependencies || {}) };
      if (d.next) kinds.add('nextjs');
      if (d.electron) kinds.add('electron');
      if (d.expo || d['react-native']) kinds.add('expo');
      if (d.firebase) kinds.add('firebase');
    }
    if (await exists(path.join(sub, 'requirements.txt')) || await exists(path.join(sub, 'pyproject.toml'))) kinds.add('python');
    if (await exists(path.join(sub, 'pubspec.yaml'))) kinds.add('flutter');
    if (await exists(path.join(sub, 'Dockerfile'))) kinds.add('docker');
    const req = await readText(path.join(sub, 'requirements.txt'), 64 * 1024);
    if (req && /firebase/i.test(req)) kinds.add('firebase');
  }
  return { name, path: dir, isGit, kinds: [...kinds].sort() };
}
