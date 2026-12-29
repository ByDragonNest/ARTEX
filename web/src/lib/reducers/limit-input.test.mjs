import assert from "node:assert/strict";
import test from "node:test";

const { parseLimit } = await import("./limit-input.ts");

test("an empty field is not a value, so it never becomes 'no limit'", () => {
  for (const raw of ["", "   "]) assert.equal(parseLimit(raw), undefined);
});

test("a typed 0 stays 0, whole numbers pass", () => {
  assert.equal(parseLimit("0"), 0);
  assert.equal(parseLimit(" 25 "), 25);
});

test("decimals, negatives and other text are refused", () => {
  for (const raw of ["0.5", "1.0", "-1", "1e3", "abc", "3,000", "99999999999999999999"]) {
    assert.equal(parseLimit(raw), null, raw);
  }
});
