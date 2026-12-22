import { useState } from "preact/hooks";
import { basename } from "./format";
import type { ComponentChildren } from "preact";

type ThemePref = "auto" | "light" | "dark";
const NEXT: Record<ThemePref, ThemePref> = { auto: "light", light: "dark", dark: "auto" };

// The page chrome shared by the static report and the live site: brand, optional scanned path,
// the SAMPLE FILE label, the theme toggle, and whatever content the caller renders.
export function Shell(
  { path, sample, children }: { path?: string; sample?: boolean; children: ComponentChildren },
) {
  const [theme, setTheme] = useState<ThemePref>("auto");
  function applyTheme(t: ThemePref) {
    setTheme(t);
    const el = document.documentElement;
    if (t === "auto") el.removeAttribute("data-theme");
    else el.dataset.theme = t;
  }
  return (
    <div class="wrap">
      <header class="topbar">
        <span class="brand"><span class="lens">Loader</span>Lens</span>
        {path ? <span class="path">{basename(path)}</span> : null}
        {sample ? <span class="badge unan samplebadge">SAMPLE FILE</span> : null}
        <span class="spacer" />
        <button class="themebtn" onClick={() => applyTheme(NEXT[theme])}
          aria-label={`Colour theme: ${theme}. Activate to switch.`}>Theme: {theme}</button>
      </header>
      <main>
      {sample ? (
        <p class="samplebanner" role="note">Sample file: a real scan of a bundled harmless test file.</p>
      ) : null}
      {children}
      </main>
    </div>
  );
}
