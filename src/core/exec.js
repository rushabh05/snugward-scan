import { execFile, spawn } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import path from 'node:path';

const IS_WIN = process.platform === 'win32';

/**
 * Windows only: find a bare program name ("git") on PATH, the way a shell would, but never in the
 * current folder. CreateProcess (and so execFile) looks in the current folder first, so running
 * Snugward from inside an untrusted repo that ships its own git.exe would run that file instead.
 * Only .exe and .com are considered: execFile cannot start .cmd/.bat without a shell.
 * @param {string} cmd @param {NodeJS.ProcessEnv} [env]
 * @returns {string|null} absolute path; the name unchanged when it is already a path; null when not on PATH
 *   (fail closed: never fall back to a lookup that includes the current folder)
 */
export function resolveOnPath(cmd, env = process.env) {
  if (!cmd || /[\\/]/.test(cmd) || path.win32.isAbsolute(cmd)) return cmd;
  const hit = pathCache.get(cmd);
  if (hit !== undefined) return hit;
  const PATH = env.PATH ?? env.Path ?? env.path ?? '';
  const exts = /\.(exe|com)$/i.test(cmd) ? [''] : ['.exe', '.com'];
  let found = null;
  outer: for (const dir of PATH.split(';').map((d) => d.trim().replace(/^"(.*)"$/, '$1')).filter((d) => d && path.win32.isAbsolute(d))) {
    for (const ext of exts) {
      const p = path.win32.join(dir, cmd + ext);
      try { if (existsSync(p) && statSync(p).isFile()) { found = p; break outer; } } catch { /* unreadable dir */ }
    }
  }
  pathCache.set(cmd, found);
  return found;
}
const pathCache = new Map();

/**
 * Environment for a child process. Inside the Windows app the engine runs on Snugward.exe with
 * ELECTRON_RUN_AS_NODE=1; other programs must not inherit it (an Electron app such as VS Code would
 * start as plain Node). Snugward starting itself again (process.execPath) keeps it.
 * @param {string} file @param {NodeJS.ProcessEnv} [env]
 */
export function childEnv(file, env = process.env, execPath = process.execPath) {
  if (!env || env.ELECTRON_RUN_AS_NODE == null || file === execPath) return env;
  const { ELECTRON_RUN_AS_NODE: _drop, ...rest } = env;
  return rest;
}

/**
 * Run a program WITHOUT a shell. Never throws: inspect `code`.
 * Args are passed as an array, so scanned content can never be interpreted as shell.
 * @param {string} cmd
 * @param {string[]} [args]
 * @param {{cwd?: string, timeoutMs?: number, input?: string, maxBuffer?: number, env?: NodeJS.ProcessEnv}} [opts]
 * @returns {Promise<{code: number, stdout: string, stderr: string, timedOut: boolean}>}
 */
export function run(cmd, args = [], opts = {}) {
  const { cwd, timeoutMs = 15000, input, maxBuffer = 32 * 1024 * 1024, env } = opts;
  const file = IS_WIN ? resolveOnPath(cmd, env ?? process.env) : cmd;
  return new Promise((resolve) => {
    if (file == null) { resolve({ code: 127, stdout: '', stderr: `${cmd} was not found on PATH`, timedOut: false }); return; }
    let child;
    try {
      child = execFile(file, args, { cwd, timeout: timeoutMs, maxBuffer, env: childEnv(file, env ?? process.env), windowsHide: true },
        (err, stdout, stderr) => {
          const code = err ? (typeof err.code === 'number' ? err.code : 1) : 0;
          resolve({ code, stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), timedOut: Boolean(err && err.killed) });
        });
    } catch (e) {
      resolve({ code: 127, stdout: '', stderr: String(e), timedOut: false });
      return;
    }
    // A child that exits before reading stdin makes the write fail with EPIPE; that is not our error.
    child.stdin?.on('error', () => {});
    if (input != null && child.stdin) { child.stdin.end(input); }
  });
}

/**
 * Settings for every git command Snugward runs inside a folder it scans. That folder's .git/config is
 * not to be trusted (a repo handed over as a zip or a shared folder brings its own), and git runs
 * programs named there: `diff.<driver>.textconv` from `git log -p` (proven: the history scan ran it),
 * `core.fsmonitor` from commands that refresh the index, `gpg.program` when `log.showSignature` is on.
 * Command-line config wins over the repo's. Diffs also pass --no-ext-diff and --no-textconv.
 */
export const GIT_SAFE_CONFIG = Object.freeze(['-c', 'core.fsmonitor=', '-c', 'log.showSignature=false', '-c', 'core.untrackedCache=false']);

/** run('git', …) with GIT_SAFE_CONFIG in front of `args`. */
export function git(args, opts = {}) {
  return run('git', [...GIT_SAFE_CONFIG, ...args], opts);
}

/** Run and return trimmed stdout, or null on non-zero exit. */
export async function out(cmd, args = [], opts = {}) {
  const r = await run(cmd, args, opts);
  return r.code === 0 ? r.stdout.trim() : null;
}

const whichCache = new Map();
/**
 * Absolute path of a program on PATH, or null. macOS: /usr/bin/which. Windows: where.exe, limited to
 * PATH ($PATH:name) so the current folder is never searched.
 * @param {string} bin
 * @param {{platform?: string, exec?: typeof run, env?: NodeJS.ProcessEnv}} [opts]
 * @returns {Promise<string|null>}
 */
export async function which(bin, { platform = process.platform, exec = run, env = process.env } = {}) {
  if (typeof bin !== 'string' || !/^[\w.+-]{1,100}$/.test(bin)) return null;
  const key = `${platform}:${bin}`;
  if (exec === run && whichCache.has(key)) return whichCache.get(key);
  let p = null;
  if (platform === 'win32') {
    const sr = String(env.SystemRoot || env.SYSTEMROOT || env.windir || '');
    const root = /^[A-Za-z]:\\Windows$/i.test(sr) ? sr : 'C:\\Windows'; // same rule as win.js systemRoot()
    const r = await exec(path.win32.join(root, 'System32', 'where.exe'), [`$PATH:${bin}`], { timeoutMs: 3000, env });
    p = r.code === 0 ? (r.stdout.split(/\r?\n/).map((l) => l.trim()).find(Boolean) ?? null) : null;
  } else {
    const r = await exec('/usr/bin/which', [bin], { timeoutMs: 3000 });
    p = r.code === 0 ? r.stdout.trim().split('\n')[0] : null;
  }
  if (exec === run) whichCache.set(key, p);
  return p;
}

/**
 * Stream lines from a long-running command (e.g. `git log -p`). Stops after maxLines.
 * @param {string} cmd @param {string[]} args
 * @param {(line: string) => void|boolean} onLine return false to stop early
 * @param {{cwd?: string, timeoutMs?: number, maxLines?: number}} [opts]
 */
export function streamLines(cmd, args, onLine, opts = {}) {
  const { cwd, timeoutMs = 120000, maxLines = 2_000_000 } = opts;
  return new Promise((resolve) => {
    const file = IS_WIN ? resolveOnPath(cmd) : cmd;
    if (file == null) { resolve({ lines: 0, truncated: true }); return; }
    const child = spawn(file, args, { cwd, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, env: childEnv(file, process.env) });
    let buf = '', n = 0, stopped = false;
    const stop = () => { if (!stopped) { stopped = true; child.kill('SIGTERM'); } };
    const timer = setTimeout(stop, timeoutMs);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      if (stopped) return;
      buf += chunk;
      let i;
      while ((i = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        if (++n > maxLines || onLine(line) === false) { stop(); return; }
      }
    });
    child.on('close', (code) => { clearTimeout(timer); if (!stopped && buf) onLine(buf); resolve({ lines: n, truncated: stopped, code: stopped ? null : code }); });
    child.on('error', () => { clearTimeout(timer); resolve({ lines: n, truncated: true }); });
  });
}
