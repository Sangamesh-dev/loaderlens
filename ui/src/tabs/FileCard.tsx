import type { FileInfo } from "../types";
import { CopyButton } from "../CopyButton";

export function FileCard({ info }: { info: FileInfo }) {
  return (
    <div class="card filecard">
      <h2>File</h2>
      <dl class="facts">
        <dt>Name</dt><dd class="mono">{info.name}</dd>
        <dt>Size</dt><dd>{info.size.toLocaleString("en-US")} bytes</dd>
        <dt>SHA-256</dt>
        <dd class="hash"><span class="mono">{info.sha256}</span>
          <CopyButton text={info.sha256} label="Copy" name="Copy SHA-256" /></dd>
        <dt>Container</dt><dd>{info.container}</dd>
        <dt>Streams scanned</dt>
        <dd>
          {info.streams.length === 0 ? "none" : (
            <ul class="plain">
              {info.streams.map((s, i) => (
                <li key={i}>
                  <span class="mono">{s.member ?? "the raw file"}</span>, protocol {s.protocol ?? "0 or 1"}
                  {s.stop === "STOP" ? "" : `, decoding ended early (${s.stop}: ${s.error ?? "no detail"})`}
                </li>
              ))}
            </ul>
          )}
        </dd>
        <dt>Opcodes decoded</dt><dd>{info.opcode_count.toLocaleString("en-US")}</dd>
        <dt>Callable lookups</dt><dd>{info.callable_count.toLocaleString("en-US")}</dd>
        <dt>Opcodes LoaderLens couldn't model</dt>
        <dd>{info.unsupported_ops.length === 0 ? "none met" : (
          <ul class="plain">{info.unsupported_ops.map((o, i) => <li key={i} class="mono">{o}</li>)}</ul>
        )}</dd>
      </dl>
    </div>
  );
}
