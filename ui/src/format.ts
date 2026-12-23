// Pure formatters. Every benchmark rate is shown as a percentage AND the raw k/n count.

export function pct(x: number | null): string {
  return x == null ? "\u2014" : `${Math.round(x * 100)}%`;
}

export function kn(n: number, total: number): string {
  return `${n}/${total}`;
}

export function rate(x: number | null, n: number, total: number): string {
  return x == null ? "\u2014" : `${pct(x)} (${kn(n, total)})`;
}

// Render only the file name, never a directory path (privacy): the scanned path may expose
// the user's machine layout. Handles both / and \\ separators.
export function basename(p: string): string {
  const parts = p.split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

// A download name for a scanned file: `<name>.loaderlens.<ext>`. The name can be hostile, so path
// and shell characters, invisible characters and Windows device names are replaced.
export function exportName(name: string, ext: string): string {
  const safe = [...name.replace(/[<>:"/\\|?*\p{C}\p{Zl}\p{Zp}]/gu, "_")].slice(0, 120).join("").trim();
  const base = /^[. ]*$/.test(safe) ? "report" : safe.replace(/^(?=(con|prn|aux|nul|com\d|lpt\d)(\.|$))/i, "_");
  return `${base}.loaderlens.${ext}`;
}

export const fileName = (v: { path: string; file_info?: { name: string } | null }): string =>
  v.file_info?.name ?? basename(v.path);
