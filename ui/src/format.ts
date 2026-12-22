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
