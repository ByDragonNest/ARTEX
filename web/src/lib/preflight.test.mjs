import assert from "node:assert/strict";
import test from "node:test";

const { latestOnly, preflightText, preflightTitle, STATE_LABELS } = await import("@/lib/preflight");

const text = (code, params) => preflightText({ id: "x", state: "info", code, params });

test("a sandbox that is off limits nothing, it is not empty", () => {
  assert.equal(text("no_network_limit"), "No network limit.");
  assert.match(text("sandbox_off"), /no network limit/);
  assert.doesNotMatch(text("no_network_limit"), /empty/i);
});

test("a configured proxy is not a verified one", () => {
  assert.equal(text("proxy_unverified"), "Global proxy: configured, not verified.");
});

test("the first contact is an attempt that other requests may follow", () => {
  const line = text("first_contact", { url: "http://a.test/" });
  assert.match(line, /will try to contact http:\/\/a\.test\//);
  assert.match(line, /may follow/);
});

test("every state has a word, and hidden characters show", () => {
  for (const state of ["ok", "attention", "unknown", "info"]) assert.ok(STATE_LABELS[state]);
  assert.match(text("first_contact", { url: "http://a‮.test/" }), /⟨U\+202E⟩/);
  assert.equal(preflightTitle({ id: "sandbox" }), "Sandbox and runner");
});

test("an address that was not measured says why, and no service means no measurement", () => {
  assert.equal(text("ip_no_service"), "Not measured: no service chosen.");
  const line = text("ip_failed", { panel: "198.51.100.7", sandbox: "runner_unknown", at: "2026-01-01T00:00:00Z" });
  assert.match(line, /Panel: 198\.51\.100\.7 · sandbox: the runner did not answer/);
});

test("an answer that was overtaken is ignored", async () => {
  const run = latestOnly();
  const seen = [];
  let slow;
  const first = run(new Promise((resolve) => (slow = resolve)), (v) => seen.push(v), assert.fail);
  await run(Promise.resolve("new"), (v) => seen.push(v), assert.fail);
  slow("old");
  await first;
  assert.deepEqual(seen, ["new"]);
});

test("with a proxy the card says where names are resolved", () => {
  assert.match(text("dns_from_pc"), /resolves target names from this PC/);
});
