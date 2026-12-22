import { useMemo, useState } from "preact/hooks";
import type { VerdictVector } from "../types";

interface Row {
  key: string; module: string; name: string; cls: string; via: string;
  member: string; pos: number;
}

export function Evidence({ vector }: { vector: VerdictVector }) {
  const rows: Row[] = useMemo(() => {
    const out: Row[] = [];
    for (const p of vector.verdicts)
      for (const f of p.findings)
        out.push({ key: p.key, module: f.module, name: f.name, cls: f.cls, via: f.via,
          member: f.member ?? "\u2014", pos: f.pos });
    return out;
  }, [vector]);

  const profiles = useMemo(() => Array.from(new Set(rows.map((r) => r.key))), [rows]);
  const classes = useMemo(() => Array.from(new Set(rows.map((r) => r.cls))), [rows]);
  const [profile, setProfile] = useState("all");
  const [cls, setCls] = useState("all");
  const [sortKey, setSortKey] = useState<keyof Row>("pos");
  const [asc, setAsc] = useState(true);

  const view = useMemo(() => {
    const v = rows.filter((r) => (profile === "all" || r.key === profile) && (cls === "all" || r.cls === cls));
    return [...v].sort((a, b) => {
      const x = a[sortKey], y = b[sortKey];
      const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return asc ? c : -c;
    });
  }, [rows, profile, cls, sortKey, asc]);

  if (rows.length === 0)
    return (
      <div class="card">
        <p class="empty">No findings: no non-allowlisted call was reached by any loader profile.</p>
      </div>
    );

  function th(k: keyof Row, label: string) {
    return (
      <th>
        <button onClick={() => { if (sortKey === k) setAsc(!asc); else { setSortKey(k); setAsc(true); } }}
          aria-label={`Sort by ${label}`}>{label}{sortKey === k ? (asc ? " \u2191" : " \u2193") : ""}</button>
      </th>
    );
  }

  return (
    <div class="card">
      <div class="controls">
        <label>Profile{" "}
          <select value={profile} onChange={(e) => setProfile((e.target as HTMLSelectElement).value)}>
            <option value="all">all</option>
            {profiles.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </label>
        <label>Class{" "}
          <select value={cls} onChange={(e) => setCls((e.target as HTMLSelectElement).value)}>
            <option value="all">all</option>
            {classes.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        <span class="pill">{view.length} of {rows.length} findings</span>
      </div>
      <div class="tablewrap">
        <table>
        <thead>
          <tr>
            {th("key", "Profile")}{th("module", "Module")}{th("name", "Callee")}{th("cls", "Class")}
            {th("via", "Via")}{th("member", "Stream")}{th("pos", "Byte")}
          </tr>
        </thead>
        <tbody>
          {view.map((r, i) => (
            <tr key={i}>
              <td>{r.key}</td><td class="mono">{r.module}</td><td class="mono">{r.name}</td>
              <td>{r.cls}</td><td>{r.via}</td><td class="mono">{r.member}</td><td class="mono">{r.pos}</td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
    </div>
  );
}
