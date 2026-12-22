import { describe, expect, it } from "vitest";
import { basename, kn, pct, rate } from "../src/format";

describe("formatters show n with every rate", () => {
  it("pct rounds and handles null", () => {
    expect(pct(0.79)).toBe("79%");
    expect(pct(0)).toBe("0%");
    expect(pct(null)).toBe("\u2014");
  });
  it("kn is a raw count", () => {
    expect(kn(15, 19)).toBe("15/19");
  });
  it("rate shows percentage AND k/n", () => {
    expect(rate(0.79, 15, 19)).toBe("79% (15/19)");
    expect(rate(0, 0, 16)).toBe("0% (0/16)");
    expect(rate(null, 0, 0)).toBe("\u2014");
  });
});

describe("basename strips any directory path (privacy)", () => {
  it("drops posix and windows separators", () => {
    expect(basename("/home/alice/secret/model.pt")).toBe("model.pt");
    expect(basename("C:\\Users\\alice\\model.pt")).toBe("model.pt");
    expect(basename("model.pt")).toBe("model.pt");
  });
  it("the rendered name contains no path separator", () => {
    for (const p of ["/a/b/c.pt", "C:\\x\\y\\z.bin", "./rel/path/f.pkl"]) {
      expect(basename(p).includes("/")).toBe(false);
      expect(basename(p).includes("\\")).toBe(false);
    }
  });
});
