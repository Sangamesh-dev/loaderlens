// Human-readable verdict pills. The primary label is a plain-English sentence; the raw
// EFFECT / OUTCOME pair is shown as small secondary text (see Verdict.tsx). The mapping never
// reports a SAFER outcome than reality: a resolved SINK/UNKNOWN_CALLABLE is "Runs ..." even when
// the tail is UNANALYZABLE (the dangerous call was already reached).
import type { Effect, Outcome } from "./types";

export function pillPrimary(effect: Effect, outcome: Outcome, callee?: string): string {
  const runs = effect === "SINK" || effect === "UNKNOWN_CALLABLE";
  const reached =
    outcome === "COMPLETES" || outcome === "RAISES_AFTER_EFFECTS" || outcome === "UNANALYZABLE";
  if (runs && reached) {
    const what = effect === "SINK" ? `Runs ${callee ?? "code"}` : "Runs unknown code";
    return outcome === "RAISES_AFTER_EFFECTS" ? `${what}, then errors` : what;
  }
  if (outcome === "BLOCKED_BY_LOADER") return "Blocked by loader";
  if (outcome === "UNANALYZABLE") return "Can't analyse safely";
  if (outcome === "COMPLETES") return "Loads safely";
  return "Fails to load"; // RAISES_AFTER_EFFECTS with no dangerous effect
}

// Pickle opcode byte -> name, from pickletools.opcodes (the same table loaderlens uses). Used to
// annotate the loader's "Unsupported operand N" note with the opcode it stopped on.
export const OPCODE_NAMES: Record<number, string> = {40: "MARK", 41: "EMPTY_TUPLE", 46: "STOP", 48: "POP", 49: "POP_MARK", 50: "DUP", 66: "BINBYTES", 67: "SHORT_BINBYTES", 70: "FLOAT", 71: "BINFLOAT", 73: "INT", 74: "BININT", 75: "BININT1", 76: "LONG", 77: "BININT2", 78: "NONE", 80: "PERSID", 81: "BINPERSID", 82: "REDUCE", 83: "STRING", 84: "BINSTRING", 85: "SHORT_BINSTRING", 86: "UNICODE", 88: "BINUNICODE", 93: "EMPTY_LIST", 97: "APPEND", 98: "BUILD", 99: "GLOBAL", 100: "DICT", 101: "APPENDS", 103: "GET", 104: "BINGET", 105: "INST", 106: "LONG_BINGET", 108: "LIST", 111: "OBJ", 112: "PUT", 113: "BINPUT", 114: "LONG_BINPUT", 115: "SETITEM", 116: "TUPLE", 117: "SETITEMS", 125: "EMPTY_DICT", 128: "PROTO", 129: "NEWOBJ", 130: "EXT1", 131: "EXT2", 132: "EXT4", 133: "TUPLE1", 134: "TUPLE2", 135: "TUPLE3", 136: "NEWTRUE", 137: "NEWFALSE", 138: "LONG1", 139: "LONG4", 140: "SHORT_BINUNICODE", 141: "BINUNICODE8", 142: "BINBYTES8", 143: "EMPTY_SET", 144: "ADDITEMS", 145: "FROZENSET", 146: "NEWOBJ_EX", 147: "STACK_GLOBAL", 148: "MEMOIZE", 149: "FRAME", 150: "BYTEARRAY8", 151: "NEXT_BUFFER", 152: "READONLY_BUFFER"};

export function withOpcodeNames(note: string): string {
  return note.replace(/Unsupported operand (\d+)/g, (m, n) => {
    const name = OPCODE_NAMES[Number(n)];
    return name ? `${m} (${name})` : m;
  });
}
