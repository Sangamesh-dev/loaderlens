import { useEffect, useRef, useState } from "preact/hooks";
import type { ReportData } from "./types";
import { Verdict } from "./tabs/Verdict";
import { Evidence } from "./tabs/Evidence";
import { Compare } from "./tabs/Compare";
import { HowItWorks } from "./tabs/HowItWorks";
import { Export } from "./tabs/Export";
import { endPrint, preparePrint } from "./print";

const TABS = [
  { id: "verdict", label: "Verdict" },
  { id: "evidence", label: "Evidence" },
  { id: "compare", label: "Compare" },
  { id: "how", label: "How it works" },
  { id: "export", label: "Export" },
] as const;

export type TabId = (typeof TABS)[number]["id"];

export function ReportTabs(
  { data, sample, initialTab = "verdict" }: { data: ReportData; sample?: boolean; initialTab?: TabId },
) {
  const [active, setActive] = useState(() => {
    const i = TABS.findIndex((t) => t.id === initialTab);
    return i < 0 ? 0 : i;
  });
  useEffect(() => {
    const before = () => preparePrint(data, sample);
    addEventListener("beforeprint", before);
    addEventListener("afterprint", endPrint);
    return () => {
      removeEventListener("beforeprint", before);
      removeEventListener("afterprint", endPrint);
      endPrint();
    };
  }, [data, sample]);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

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
    <Export data={data} sample={sample} />,
  ];

  return (
    <>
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
          {active === i ? <div class="panel-in">{panels[i]}</div> : null}
        </div>
      ))}
    </>
  );
}
