import { describe, expect, it } from "vitest";
import { OPCODE_NAMES, pillPrimary, withOpcodeNames } from "../src/pills";
import type { Effect, Outcome } from "../src/types";

const EFFECTS: Effect[] = ["NONE", "SAFE_ONLY", "SINK", "UNKNOWN_CALLABLE"];
const OUTCOMES: Outcome[] = ["COMPLETES", "RAISES_AFTER_EFFECTS", "BLOCKED_BY_LOADER", "UNANALYZABLE"];

// Full table so every enum pair is pinned. callee = "builtins.open".
const EXPECT: Record<Effect, Record<Outcome, string>> = {
  NONE: {
    COMPLETES: "Loads safely",
    RAISES_AFTER_EFFECTS: "Fails to load",
    BLOCKED_BY_LOADER: "Blocked by loader",
    UNANALYZABLE: "Can't analyse safely",
  },
  SAFE_ONLY: {
    COMPLETES: "Loads safely",
    RAISES_AFTER_EFFECTS: "Fails to load",
    BLOCKED_BY_LOADER: "Blocked by loader",
    UNANALYZABLE: "Can't analyse safely",
  },
  SINK: {
    COMPLETES: "Runs builtins.open",
    RAISES_AFTER_EFFECTS: "Runs builtins.open, then errors",
    BLOCKED_BY_LOADER: "Blocked by loader",
    UNANALYZABLE: "Runs builtins.open", // sink reached; never report safer than reality
  },
  UNKNOWN_CALLABLE: {
    COMPLETES: "Runs unknown code",
    RAISES_AFTER_EFFECTS: "Runs unknown code, then errors",
    BLOCKED_BY_LOADER: "Blocked by loader",
    UNANALYZABLE: "Runs unknown code",
  },
};

describe("pillPrimary covers every effect x outcome pair", () => {
  for (const e of EFFECTS)
    for (const o of OUTCOMES)
      it(`${e} / ${o}`, () => {
        expect(pillPrimary(e, o, "builtins.open")).toBe(EXPECT[e][o]);
      });
});

it("falls back to 'code' when a sink has no callee", () => {
  expect(pillPrimary("SINK", "COMPLETES")).toBe("Runs code");
});

describe("withOpcodeNames appends the real pickle opcode name", () => {
  it("maps 140 to SHORT_BINUNICODE (NOT STACK_GLOBAL, which is 147)", () => {
    expect(OPCODE_NAMES[140]).toBe("SHORT_BINUNICODE");
    expect(OPCODE_NAMES[147]).toBe("STACK_GLOBAL");
    expect(withOpcodeNames("UnpicklingError: Unsupported operand 140")).toBe(
      "UnpicklingError: Unsupported operand 140 (SHORT_BINUNICODE)",
    );
  });
  it("leaves unknown operands and other text untouched", () => {
    expect(withOpcodeNames("Unsupported operand 9999")).toBe("Unsupported operand 9999");
    expect(withOpcodeNames("no findings")).toBe("no findings");
  });
});
