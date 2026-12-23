// Colours and the progress bar. Plain text when the output isn't a terminal or NO_COLOR is set.
const useColor = process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';
const esc = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));
export const c = { bold: esc('1'), gray: esc('90'), green: esc('32'), yellow: esc('33') };
const SEVERITY = { critical: esc('31'), high: esc('38;5;208'), medium: esc('33'), low: esc('34'), info: esc('90') };
export const dot = (severity) => (SEVERITY[severity] || c.gray)('●');

export function progressBar(done, total, label = '') {
  const width = 28;
  const n = total ? Math.round((done / total) * width) : 0;
  return `  ${'█'.repeat(n)}${c.gray('░'.repeat(width - n))} ${c.gray(`${done}/${total}  ${label.slice(0, 50)}`)}`;
}
