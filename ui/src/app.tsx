import { useRef, useState } from "preact/hooks";
import type { ReportData } from "./types";
import { Verdict } from "./tabs/Verdict";
import { Evidence } from "./tabs/Evidence";
import { Compare } from "./tabs/Compare";
import { HowItWorks } from "./tabs/HowItWorks";
import { Export } from "./tabs/Export";

const TABS = [
  { id: "verdict", label: "Verdict" },
  { id: "evidence", label: "Evidence" },
  { id: "compare", label: "Compare" },
  { id: "how", label: "How it works" },
  { id: "export", label: "Export" },
] as const;

type ThemePref = "auto" | "light" | "dark";
const NEXT: Record<ThemePref, ThemePref> = { auto: "light", light: "dark", dark: "auto" };

export function App({ data }: { data: ReportData }) {
  const [active, setActive] = useState(0);
  const [theme, setTheme] = useState<ThemePref>("auto");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  function applyTheme(t: ThemePref) {
    setTheme(t);
    const el = document.documentElement;
    if (t === "auto") el.removeAttribute("data-theme");
    else el.dataset.theme = t;
  }

  function onKey(e: KeyboardEvent, i: number) {
    let next = i;
    if (e.key === "ArrowRight") next = (i + 1) % TABS.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = TABS.length - 1;
    else return;
    e.preventDefault();
    setActive(next);
    tabRefs.current[next]?.focus();
  }

  const panels = [
    <Verdict vector={data.vector} />,
    <Evidence vector={data.vector} />,
    <Compare bench={data.bench} />,
    <HowItWorks />,
    <Export data={data} />,
  ];

  return (
    <div class="wrap">
      <div class="topbar">
        <span class="brand"><span class="lens">Loader</span>Lens</span>
        <span class="path">{data.vector.path}</span>
        <span class="spacer" />
        <button class="themebtn" onClick={() => applyTheme(NEXT[theme])}
          aria-label={`Colour theme: ${theme}. Activate to switch.`}>Theme: {theme}</button>
      </div>

      <div class="tabs" role="tablist" aria-label="Report sections">
        {TABS.map((t, i) => (
          <button key={t.id} ref={(el) => { tabRefs.current[i] = el; }} role="tab" id={`tab-${t.id}`}
            class="tab" aria-selected={active === i} aria-controls={`panel-${t.id}`}
            tabIndex={active === i ? 0 : -1} onClick={() => setActive(i)} onKeyDown={(e) => onKey(e, i)}>
            {t.label}
          </button>
        ))}
      </div>

      {TABS.map((t, i) => (
        <div key={t.id} role="tabpanel" id={`panel-${t.id}`} aria-labelledby={`tab-${t.id}`}
          class="panel" hidden={active !== i} tabIndex={0}>
          {active === i ? panels[i] : null}
        </div>
      ))}
    </div>
  );
}
