import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else if (/\.(ts|tsx)$/.test(e.name)) out.push(p);
  }
  return out;
}

const BANNED = ["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "eval(", "new Function", "insertAdjacentHTML"];

describe("no unsafe HTML sinks in the UI source", () => {
  const files = walk(join(__dirname, "..", "src"));
  it("found source files", () => expect(files.length).toBeGreaterThan(5));
  for (const f of files) {
    it(`${f.replace(/.*src/, "src")} uses no raw-HTML sink`, () => {
      // strip comments so our own security warnings ("never innerHTML") don't trip the check
      const code = readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
      for (const bad of BANNED) expect(code, `${bad} found`).not.toContain(bad);
    });
  }
});
