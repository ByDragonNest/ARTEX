import { hasHiddenText, visibleText } from "./visible-text.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("invisible and text-reordering characters are shown as code points", () => {
  assert.equal(visibleText("a\u202Eb"), "a⟨U+202E⟩b");
  for (const code of [0x0, 0x8, 0xb, 0xd, 0x1b, 0x7f, 0x85, 0xad, 0x61c, 0x200b, 0x200f, 0x2028, 0x202a]) {
    assert.match(visibleText(String.fromCodePoint(code)), /^⟨U\+[0-9A-F]{4}⟩$/, code.toString(16));
  }
  for (const code of [0x2060, 0x2066, 0x2069, 0xfeff, 0xe0000, 0xe0041, 0xe007f]) {
    assert.match(visibleText(String.fromCodePoint(code)), /^⟨U\+[0-9A-F]{4,5}⟩$/, code.toString(16));
  }
});

test("ordinary text, tabs and newlines are left alone", () => {
  const text = "curl 'https://h.lab/?q=è&x=中' \\\n\t-v 😀";
  assert.equal(visibleText(text), text);
  assert.equal(hasHiddenText(text), false);
});

test("hidden characters are found in nested values and keys, repeatedly", () => {
  const input = { command: "ls", env: [{ "a\u200Bb": 1 }] };
  assert.equal(hasHiddenText(input), true);
  assert.equal(hasHiddenText(input), true);
  assert.equal(hasHiddenText(["x", undefined, null, 3]), false);
});
