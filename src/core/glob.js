// Glob matching that can't be made slow. Ignore files (.gitignore, .dockerignore, .snugwardignore) come
// from the repos Snugward scans, so a hostile one could hold a pattern like `*a*a*a*a*a*a*a*a*a*a*a*b`.
// Turned into a regular expression, that backtracks exponentially (93 s for one 40-character name)
// and blocks the whole engine, and a stray `[\]` made `new RegExp` throw and drop a scanner's
// findings. Here the pattern is run as a small state machine instead: time is bounded by
// text length × pattern length, and no input can throw.

const MAX_PATTERN = 512;
const MAX_TEXT = 8192;

/**
 * @param {string} glob
 * @param {{star?: 'segment'|'any', globstar?: boolean, question?: boolean, classes?: boolean, escapes?: boolean}} [o]
 *   star 'segment': `*` stays inside one path segment (never matches "/"); 'any': `*` matches anything.
 *   globstar: `**` matches across segments and a `**​/` prefix may match nothing (.gitignore rules).
 *   question: `?` is one character (not "/"). classes: `[abc]`, `[a-z]`, `[!x]`. escapes: `\x` is a literal x.
 * @returns {(text: string) => boolean} never throws; patterns over 512 characters match nothing.
 */
export function compileGlob(glob, { star = 'segment', globstar = true, question = true, classes = true, escapes = true } = {}) {
  const g = String(glob ?? '');
  if (g.length > MAX_PATTERN) return () => false;
  /** @type {{t: string, c?: string, test?: (ch: string) => boolean, b?: number}[]} */
  const S = [];
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (globstar && g[i + 1] === '*') {
        let j = i; while (g[j] === '*') j++;
        if (g[j] === '/') { S.push({ t: 'split' }, { t: 'dsl' }); i = j; }  // `**/`: nothing, or anything ending in "/"
        else { S.push({ t: 'dstar' }); i = j - 1; }
      } else {
        while (g[i + 1] === '*' && !globstar) i++;                             // `***` is one star
        S.push({ t: star === 'any' ? 'dstar' : 'star' });
      }
    } else if (c === '?' && question) S.push({ t: 'one' });
    else if (c === '[' && classes) {
      const cls = parseClass(g, i);
      if (cls) { S.push({ t: 'cls', test: cls.test }); i = cls.end; } else S.push({ t: 'lit', c });
    } else if (c === '\\' && escapes && i + 1 < g.length) { S.push({ t: 'lit', c: g[++i] }); }
    else S.push({ t: 'lit', c });
  }
  // `split` jumps to the state after its `dsl` partner or into it.
  for (let k = 0; k < S.length; k++) if (S[k].t === 'split') S[k].b = k + 2;
  const END = S.length;
  const mark = new Uint32Array(END + 1);
  let gen = 0;

  return (text) => {
    const s = String(text ?? '');
    if (s.length > MAX_TEXT) return false;
    let cur = [];
    gen += 2; if (gen > 0xfffffff0) { mark.fill(0); gen = 2; }
    const add = (list, k, stamp) => {
      // epsilon closure, iterative: star-like states may be skipped, `split` may skip its group
      const stack = [k];
      while (stack.length) {
        const x = stack.pop();
        if (mark[x] === stamp) continue;
        mark[x] = stamp;
        list.push(x);
        if (x === END) continue;
        const st = S[x].t;
        if (st === 'star' || st === 'dstar') stack.push(x + 1);
        else if (st === 'split') { stack.push(x + 1, S[x].b); }
      }
    };
    add(cur, 0, gen);
    for (let i = 0; i < s.length && cur.length; i++) {
      const ch = s[i];
      const next = [];
      const stamp = gen + 1;
      for (const x of cur) {
        if (x === END) continue;
        const st = S[x];
        switch (st.t) {
          case 'lit': if (ch === st.c) add(next, x + 1, stamp); break;
          case 'one': if (ch !== '/') add(next, x + 1, stamp); break;
          case 'cls': if (ch !== '/' && st.test(ch)) add(next, x + 1, stamp); break;
          case 'star': if (ch !== '/') add(next, x, stamp); break;
          case 'dstar': add(next, x, stamp); break;
          case 'dsl': add(next, x, stamp); if (ch === '/') add(next, x + 1, stamp); break;
          default: break; // split: epsilon only
        }
      }
      gen += 1;
      cur = next;
    }
    gen += 1;
    return cur.includes(END);
  };
}

/** `[...]` starting at g[i]: fnmatch rules (`]` right after `[` or `[!` is literal). null if never closed. */
function parseClass(g, i) {
  let j = i + 1;
  let neg = false;
  if (g[j] === '!' || g[j] === '^') { neg = true; j++; }
  const items = [];
  let first = true;
  while (j < g.length && (g[j] !== ']' || first)) {
    first = false;
    let a = g[j];
    if (a === '\\' && j + 1 < g.length) a = g[++j];
    if (g[j + 1] === '-' && j + 2 < g.length && g[j + 2] !== ']') {
      let b = g[j + 2];
      let skip = 2;
      if (b === '\\' && j + 3 < g.length) { b = g[j + 3]; skip = 3; }
      items.push([a, b]);
      j += skip + 1;
    } else { items.push([a, a]); j++; }
  }
  if (j >= g.length) return null;
  const test = (ch) => {
    let hit = false;
    for (const [lo, hi] of items) if (ch >= lo && ch <= hi) { hit = true; break; }
    return hit !== neg;
  };
  return { test, end: j };
}
