import assert from "node:assert/strict";
import test from "node:test";

const {
  assetHost,
  companyEntryLabel,
  egressEntryLabel,
  egressReasonLabel,
  egressRowLabel,
  egressViaList,
  frozenNetworkChange,
  openedByTurbo,
} = await import("@/lib/scope-state");

test("a domain entry says it opens its subdomains, a network does not", () => {
  assert.equal(egressEntryLabel({ kind: "domain", value: "a.example" }), "a.example and its subdomains");
  assert.equal(egressEntryLabel({ kind: "cidr", value: "198.51.100.0/24" }), "198.51.100.0/24");
});

test("re-approving a company lists what enters and what leaves", () => {
  const a = { kind: "domain", value: "a.example" };
  const b = { kind: "domain", value: "b.example" };
  const c = { kind: "cidr", value: "198.51.100.0/24" };
  assert.deepEqual(frozenNetworkChange([a, b], [b, c]), { added: [c], removed: [a] });
  assert.deepEqual(frozenNetworkChange([], [a]), { added: [a], removed: [] });
});

test("what still opens a value is named, and every reason has a text", () => {
  assert.equal(
    egressViaList([
      { type: "scope", value: "example.com" },
      { type: "company", value: "a.example", name: "Acme" },
    ]),
    "scope entry example.com, company Acme (a.example)",
  );
  for (const reason of [
    "blocked",
    "invalid_name",
    "invalid_address",
    "no_frozen_entries",
    "inherited",
    "policy_error",
  ]) {
    assert.notEqual(egressReasonLabel(reason), "", reason);
  }
});

test("an approved auto row was opened by Turbo, a manual one was not", () => {
  assert.equal(openedByTurbo({ approved_by_operator: true, source: "auto" }), true);
  assert.equal(openedByTurbo({ approved_by_operator: true, source: "manual" }), false);
  assert.equal(openedByTurbo({ approved_by_operator: false, source: "auto" }), false);
});

const { runBroadScopeWrite } = await import("@/lib/broad-scope");
const { latest } = await import("@/lib/latest");

test("a state other than open says what still reaches the value", () => {
  const row = { egress_state: "closed" };
  assert.equal(egressRowLabel(row), "Not open");
  assert.equal(egressRowLabel({ ...row, egress_panel_tools: true }), "Closed to commands");
  assert.equal(
    egressRowLabel({ ...row, egress_via: [{ type: "scope", value: "a.example" }] }),
    "Not opened by this row",
  );
  const entry = { kind: "domain", value: "a.example", open: false };
  assert.match(
    companyEntryLabel({ ...entry, via: [{ type: "company", value: "a.example", name: "Acme" }] }, "Not open"),
    /already reachable through company Acme/,
  );
  assert.match(companyEntryLabel({ ...entry, panel_tools: true }, "Not open"), /panel tools/);
  assert.equal(companyEntryLabel(entry, ""), "a.example and its subdomains");
});

test("choosing the typed value writes it instead of the wider one", async () => {
  const writes = [];
  const broad = (value, narrower) =>
    Object.assign(new Error("broad"), { confirm: { value, reason: "wider", narrower } });
  const wrote = await runBroadScopeWrite(
    async (question) => {
      assert.equal(question.narrower, "app.example.com");
      return "narrow";
    },
    async () => {
      writes.push("wide");
      throw broad("example.com", "app.example.com");
    },
    async (value, confirm) => {
      writes.push([value, confirm]);
    },
  );
  assert.equal(wrote, true);
  assert.deepEqual(writes, ["wide", ["app.example.com", undefined]]);
  const declined = await runBroadScopeWrite(
    async () => false,
    async () => {
      throw broad("github.io");
    },
  );
  assert.equal(declined, false);
});

test("the answer to a preview of outdated text is dropped", () => {
  const start = latest();
  const first = start();
  assert.equal(first(), true);
  start(); // the text changed, or the sheet was reopened
  assert.equal(first(), false);
});

test("the revoke dialog names the host the server revokes", () => {
  assert.equal(assetHost({ type: "endpoint", url: "https://app.example/a", ip: "198.51.100.7" }), "app.example");
  assert.equal(assetHost({ type: "ip", domain: "a.example", ip: "198.51.100.7" }), "198.51.100.7");
  assert.equal(assetHost({ type: "app" }), "");
});
