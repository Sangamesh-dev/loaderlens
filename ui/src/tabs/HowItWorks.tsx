const STAGES: Array<[string, string]> = [
  ["Unpack", "Opens the container the loader would \u2014 torch zip, tar, or raw pickle \u2014 and finds the pickle stream, mirroring each loader's own reader."],
  ["Decode", "Reads pickle opcodes into a typed stream without executing any of them, handling protocol quirks and per-flavour literals."],
  ["VM", "Simulates the pickle stack machine to see which callables a load would invoke, and with what arguments. No real objects are built."],
  ["Resolver", "Classifies each resolved callable: direct sink, known gadget, allowlisted safe constructor, or unknown."],
  ["Profiles", "Replays the stream under each loader path and version (weights_only on/off, pandas, \u2026), applying that loader's real restrictions and fallbacks."],
  ["Verdict vector", "Emits one (effect, outcome) per loader path, with severity \u2014 never one blended verdict. Nothing was executed."],
];

export function HowItWorks() {
  const n = STAGES.length;
  const bw = 150, gap = 30, bh = 56, y = 20;
  const width = n * bw + (n - 1) * gap;
  return (
    <div class="cards">
      <div class="card">
        <h2>How it works</h2>
        <svg class="pipe" viewBox={`0 0 ${width} 100`} width="100%" role="img"
          aria-labelledby="pipe-title pipe-desc">
          <title id="pipe-title">LoaderLens analysis pipeline</title>
          <desc id="pipe-desc">
            Six stages in order: Unpack, Decode, VM, Resolver, Profiles, and Verdict vector. Each
            stage feeds the next; no loader ever runs the file.
          </desc>
          {STAGES.map(([label], i) => {
            const x = i * (bw + gap);
            return (
              <g key={label}>
                <rect class="pbox" x={x} y={y} width={bw} height={bh} rx="8" />
                <text class="plabel" x={x + bw / 2} y={y + bh / 2 + 5} text-anchor="middle">{label}</text>
                {i < n - 1 && (
                  <line class="parrow" x1={x + bw} y1={y + bh / 2} x2={x + bw + gap} y2={y + bh / 2}
                    marker-end="url(#ph)" />
                )}
              </g>
            );
          })}
          <defs>
            <marker id="ph" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M1 1 L8 5 L1 9" class="parrow-head" />
            </marker>
          </defs>
        </svg>
        <ol class="lim">
          {STAGES.map(([label, text]) => (
            <li key={label}><strong>{label}.</strong> {text}</li>
          ))}
        </ol>
      </div>
    </div>
  );
}
