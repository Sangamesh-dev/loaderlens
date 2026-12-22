import { useState } from "preact/hooks";

export function CopyButton({ text, label, name }: { text: string; label: string; name?: string }) {
  const [state, setState] = useState<"idle" | "ok" | "failed">("idle");
  async function copy() {
    try {
      await navigator.clipboard.writeText(text); // throws where there is no clipboard, too
      setState("ok");
    } catch {
      setState("failed");
    }
    setTimeout(() => setState("idle"), 1500);
  }
  return (
    <button class="btn" onClick={() => void copy()} aria-label={state === "idle" ? name : undefined}>
      <span role="status">{state === "ok" ? "Copied" : state === "failed" ? "Copy failed" : label}</span>
    </button>
  );
}
