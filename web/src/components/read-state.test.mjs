// D-26: "none", "zero", "off" and "denied" are shown only for a source whose latest read succeeded.
import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { combineReads, READ_OK, readFailed, readSources } = await import("@/lib/read-status");
const { PendingCount, ReadGate, UnknownValue } = await import("@/components/read-state");
const { PendingApprovalsPanel, SystemStateBadge } = await import("@/components/dashboard-status");
const { TaskEgressAllowlist } = await import("@/components/task-egress-allowlist");
const { IsolationBanner } = await import("@/components/isolation-banner");

const html = (component, props) => renderToStaticMarkup(createElement(component, props));
const noop = () => undefined;
const stale = readFailed(new Error("boom"), Date.UTC(2026, 0, 1, 10, 0));
const never = readFailed(new Error("boom"), null);
const notCurrent = { loading: undefined, never, stale };

test("each source is read on its own and remembers when it last answered", async () => {
  const lastOk = new Map();
  const sources = (fail) => ({
    good: async () => [1],
    flaky: async () => {
      if (fail) throw new Error("down");
      return [2];
    },
  });
  await readSources(sources(false), lastOk, () => 100);
  const { values, reads } = await readSources(sources(true), lastOk, () => 200);
  assert.deepEqual(values, { good: [1] });
  assert.equal(reads.good, READ_OK);
  assert.deepEqual(reads.flaky, { ok: false, error: "down", at: 100 });
  assert.equal(combineReads(READ_OK, undefined), undefined);
  assert.equal(combineReads(READ_OK, stale, undefined).ok, false);
  assert.equal(combineReads(stale, never).at, null);
});

test("an unknown value says ? and how old the data is", () => {
  assert.match(html(UnknownValue, { read: undefined }), /\?.*still loading/);
  assert.match(html(UnknownValue, { read: never }), /\?.*no data was read/);
  assert.match(html(UnknownValue, { read: stale }), /\?.*last data at /);
});

test("sidebar badge: a zero that is not current is a ?", () => {
  assert.equal(html(PendingCount, { count: 0, read: READ_OK }), "");
  assert.equal(html(PendingCount, { count: 3, read: READ_OK }), "<span>3</span>");
  assert.equal(html(PendingCount, { count: 120, read: READ_OK }), "<span>99+</span>");
  for (const read of Object.values(notCurrent)) {
    assert.match(html(PendingCount, { count: 0, read }), />\?<\/span>$/);
  }
  assert.match(html(PendingCount, { count: 2, read: stale }), />2\?<\/span>$/);
});

test("dashboard pending approvals: error, empty and present", () => {
  const none = /No pending interception approvals/;
  assert.match(html(PendingApprovalsPanel, { pending: [], read: READ_OK }), none);
  for (const [name, read] of Object.entries(notCurrent)) {
    const out = html(PendingApprovalsPanel, { pending: [], read });
    assert.doesNotMatch(out, none, name);
    assert.match(out, /Unknown: /, name);
  }
  const kept = html(PendingApprovalsPanel, { pending: [{ id: 1, tool_name: "Bash", agent_name: "w" }], read: stale });
  assert.match(kept, /Bash/);
  assert.match(kept, /last data at /);
});

test("dashboard system state: neither answer without a current read", () => {
  const props = { onText: "Configured", offText: "Not configured", onClass: "", offClass: "" };
  assert.match(html(SystemStateBadge, { ...props, read: READ_OK, on: false }), /Not configured/);
  assert.match(html(SystemStateBadge, { ...props, read: READ_OK, on: true }), />Configured</);
  for (const read of Object.values(notCurrent)) {
    for (const on of [true, false]) {
      assert.doesNotMatch(html(SystemStateBadge, { ...props, read, on }), /onfigured/);
    }
  }
});

test("list gate: the empty text needs a successful read; old rows stay under the error", () => {
  const gate = (read, empty) =>
    html(ReadGate, { read, empty, emptyText: "NOTHING", onRetry: noop, children: createElement("ul", null, "ROWS") });
  assert.match(gate(READ_OK, true), /NOTHING/);
  assert.match(gate(READ_OK, false), /ROWS/);
  for (const [name, read] of Object.entries(notCurrent)) {
    assert.doesNotMatch(gate(read, true), /NOTHING/, name);
  }
  assert.match(gate(never, true), /Load failed: boom.*Retry/);
  assert.match(gate(stale, false), /Load failed: boom.*ROWS/);
});

test("egress card: the proxy denies only on a current read with a sandbox", () => {
  const view = (extra = {}) => ({ sandbox_mode: "docker", domains: [], cidrs: null, ...extra });
  const denies = /proxy denies every connection/;
  assert.match(html(TaskEgressAllowlist, { view: view(), read: READ_OK }), denies);
  assert.equal(html(TaskEgressAllowlist, { view: null, read: never }), "");
  for (const extra of [{}, { sandbox_mode: "" }]) {
    const out = html(TaskEgressAllowlist, { view: view(extra), read: extra.sandbox_mode === "" ? READ_OK : stale });
    assert.doesNotMatch(out, denies);
    assert.match(out, /Unknown: /);
  }
  const off = html(TaskEgressAllowlist, { view: view({ sandbox_mode: "off" }), read: READ_OK });
  assert.match(off, /no egress proxy is active/);
  assert.doesNotMatch(off, denies);
  assert.match(html(TaskEgressAllowlist, { view: view({ domains: ["a.example"] }), read: stale }), /a\.example/);
});

test("isolation banner: unread is not the same as fine", () => {
  assert.equal(html(IsolationBanner, { degraded: null, unread: false, onRetry: noop }), "");
  assert.match(html(IsolationBanner, { degraded: null, unread: true, onRetry: noop }), /Isolation status unknown/);
  assert.match(html(IsolationBanner, { degraded: "why", unread: false, onRetry: noop }), /isolation is degraded/);
});
