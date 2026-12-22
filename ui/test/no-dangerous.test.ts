import { describe, expect, it } from "vitest";

// Load every UI source file as a raw string at build time (no node:fs needed), then assert none
// uses a raw-HTML sink. The security of the report rests on rendering attacker data as text nodes
// only; this test fails the build if a future edit introduces innerHTML/dangerouslySetInnerHTML/etc.
const files = import.meta.glob("../src/**/*.{ts,tsx}", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const BANNED = [
  "dangerouslySetInnerHTML",
  "innerHTML",
  "outerHTML",
  "eval(",
  "new Function",
  "insertAdjacentHTML",
];

describe("no unsafe HTML sinks in the UI source", () => {
  it("found source files", () => expect(Object.keys(files).length).toBeGreaterThan(5));
  for (const [path, text] of Object.entries(files)) {
    it(`${path} uses no raw-HTML sink`, () => {
      // strip comments so our own security warnings ("never innerHTML") don't trip the check
      const code = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
      for (const bad of BANNED) expect(code, `${bad} found`).not.toContain(bad);
    });
  }
});
