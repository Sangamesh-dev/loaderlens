import { useMemo, useState } from "preact/hooks";
import type { Severity, VerdictVector } from "../types";
import { Drawer, type Selected } from "../Drawer";
import { calleeOf, findingCount, SEVERITIES, severityBadge, visible } from "../headline";
import { Arrow } from "../Icon";

interface Row {
  key: string; severity: Severity; module: string; name: string; cls: string; via: string;
  member: string; pos: number; sel: Selected;
}
type SortKey = Exclude<keyof Row, "sel">;

export function Evidence({ vector }: { vector: VerdictVector }) {
  const rows: Row[] = useMemo(() => vector.verdicts.flatMap((p) => p.findings.map((f) => ({
    key: p.key, severity: p.severity, module: visible(f.module), name: visible(f.name), cls: f.cls, via: f.via,
    member: f.member ?? "\u2014", pos: f.pos, sel: { verdict: p, finding: f },
  }))), [vector]);

  const total = vector.verdicts.reduce((n, p) => n + findingCount(p), 0);
  const cut = vector.verdicts.filter((p) => p.more);
  const profiles = useMemo(() => Array.from(new Set(rows.map((r) => r.key))), [rows]);
  const classes = useMemo(() => Array.from(new Set(rows.map((r) => r.cls))), [rows]);
  const [query, setQuery] = useState("");
  const [profile, setProfile] = useState("all");
  const [cls, setCls] = useState("all");
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [asc, setAsc] = useState(false); // most severe first
  const [sel, setSel] = useState<Selected | null>(null);

  const view = useMemo(() => {
    const q = query.trim().toLowerCase();
    const v = rows.filter((r) => (profile === "all" || r.key === profile) && (cls === "all" || r.cls === cls)
      && (!q || `${r.key} ${r.severity} ${r.module}.${r.name} ${r.cls} ${r.via} ${r.member}`.toLowerCase().includes(q)));
    return v.sort((a, b) => {
      const x = a[sortKey], y = b[sortKey];
      const c = sortKey === "severity" ? SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
        : typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return asc ? c : -c;
    });
  }, [rows, query, profile, cls, sortKey, asc]);

  if (rows.length === 0)
    return (
      <div class="card">
        <p class="empty">{vector.verdicts.some((p) => p.outcome === "UNANALYZABLE")
          ? "No call was recorded, but LoaderLens could not fully analyse this file. Treat it as unsafe."
          : "No findings: no non-allowlisted call was reached by any loader profile."}</p>
      </div>
    );

  function th(k: SortKey, label: string) {
    const on = sortKey === k;
    return (
      <th aria-sort={on ? (asc ? "ascending" : "descending") : undefined}>
        <button onClick={() => { if (on) setAsc(!asc); else { setSortKey(k); setAsc(k !== "severity"); } }}
          aria-label={`Sort by ${label}`}>{label}{on && <> <Arrow to={asc ? "up" : "down"} /></>}</button>
      </th>
    );
  }

  return (
    <div class="card">
      <div class="controls">
        <input type="search" class="search" aria-label="Search findings" placeholder="Search findings"
          value={query} onInput={(e) => setQuery(e.currentTarget.value)} />
        <label>Profile{" "}
          <select aria-label="Profile" value={profile} onChange={(e) => setProfile(e.currentTarget.value)}>
            <option value="all">all</option>
            {profiles.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </label>
        <label>Class{" "}
          <select aria-label="Class" value={cls} onChange={(e) => setCls(e.currentTarget.value)}>
            <option value="all">all</option>
            {classes.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        <span class="pill" role="status">{view.length} of {total.toLocaleString("en-US")} findings</span>
      </div>
      {cut.length > 0 && <ul class="where">{cut.map((p) => <li key={p.key}>{p.key}: {p.more}</li>)}</ul>}
      <div class="tablewrap">
        <table class="findings">
          <thead>
            <tr>
              {th("severity", "Severity")}{th("module", "Module")}{th("name", "Callee")}{th("cls", "Class")}
              {th("key", "Profile")}{th("via", "Via")}{th("member", "Stream")}{th("pos", "Byte")}
            </tr>
          </thead>
          <tbody>
            {view.map((r, i) => (
              <tr key={i} onClick={(e) => {
                e.currentTarget.querySelector("button")?.focus(); // where focus returns on close
                setSel(r.sel);
              }}>
                <td><span class={`badge ${severityBadge(r.severity)}`}>{r.severity}</span></td>
                <td class="mono">{r.module}</td>
                <td><button class="linkbtn mono" aria-label={`Investigate ${calleeOf(r.sel.finding)}`}>
                  {r.name || "(module)"}</button></td>
                <td>{r.cls}</td><td>{r.key}</td><td>{r.via}</td><td class="mono">{r.member}</td>
                <td class="mono">{r.pos}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {view.length === 0 && <p class="empty">No finding matches. Clear the search or the filters.</p>}
      </div>
      <Drawer vector={vector} sel={sel} onClose={() => setSel(null)} />
    </div>
  );
}
