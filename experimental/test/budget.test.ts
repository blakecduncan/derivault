import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { toHex } from "viem";
import { describe, expect, it, onTestFinished } from "vitest";
import { openBudget, STANDARD_REQUEST_LIMIT } from "../src/budget.js";

const a = toHex(Buffer.alloc(32, 0xab));
const upper = `0x${"AB".repeat(32)}` as const;
const b = toHex(Buffer.alloc(32, 0xcd));

function file() {
  const dir = mkdtempSync(join(tmpdir(), "derivault-budget-"));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "requests.sqlite");
}

describe("persistent request budget", () => {
  it("fails closed on missing, invalid and previously enrolled IDs", () => {
    const budget = openBudget(file());
    try {
      expect(() => budget.used(a)).toThrow(/missing/i);
      expect(() => budget.reserve(a)).toThrow(/missing/i);
      expect(() => budget.enroll("0xaa")).toThrow(/32-byte/);
      budget.enroll(a);
      budget.reserve(upper);
      expect(() => budget.enroll(upper)).toThrow();
      expect(budget.used(a)).toBe(1);
      budget.enroll(b);
      expect(budget.used(b)).toBe(0);
    } finally {
      budget.close();
    }
    expect(() => budget.reserve(b)).toThrow();
  });

  it("shares reservations across connections and preserves the original cap on reopen", () => {
    const path = file();
    const first = openBudget(path, 2);
    const second = openBudget(path);
    try {
      first.enroll(a);
      second.reserve(a);
      first.reserve(a);
      expect(() => second.reserve(a)).toThrow(/exhausted/);
      expect(first.used(a)).toBe(2);
    } finally {
      first.close();
      second.close();
    }
    const reopened = openBudget(path);
    try {
      expect(() => reopened.reserve(a)).toThrow(/exhausted/);
      expect(reopened.used(a)).toBe(2);
    } finally {
      reopened.close();
    }
  });

  it("forbids in-memory counters and limits outside the pinned profile", () => {
    for (const path of ["", ":memory:", "file::memory:"]) {
      expect(() => openBudget(path)).toThrow(/persistent/);
    }
    expect(STANDARD_REQUEST_LIMIT).toBe(340_000);
    const path = file();
    for (const limit of [NaN, -1, 0, 1.5, 340_001, Infinity]) {
      expect(() => openBudget(path, limit)).toThrow(/limit/);
    }
  });
});
