import { skillFilePath, skillSegment } from "./skill-path.ts";
import assert from "node:assert/strict";
import test from "node:test";

// What the browser actually requests for a file of the skill "recon".
const requested = (path) => new URL(`/api/skills/recon/files/${skillFilePath(path)}`, "http://panel.invalid");

test("a file path reaches the server as typed, never as another file", () => {
  for (const path of [
    "SKILL.md#v2",
    "a?b",
    "a%2Fb",
    "100%.md",
    "with space.md",
    "scripts/run.py",
    "a\\b",
    "%2e%2e/x",
  ]) {
    const url = requested(path);
    assert.equal(url.hash, "", path);
    assert.equal(url.search, "", path);
    const sent = url.pathname.slice("/api/skills/recon/files/".length).split("/").map(decodeURIComponent).join("/");
    assert.equal(sent, path);
  }
});

test("segments the browser would rewrite are refused", () => {
  for (const path of ["", ".", "..", "a/../SKILL.md", "./SKILL.md", "a//b", "/a", "a/"]) {
    assert.throws(() => skillFilePath(path), path);
  }
  assert.throws(() => skillSegment(".."));
});
