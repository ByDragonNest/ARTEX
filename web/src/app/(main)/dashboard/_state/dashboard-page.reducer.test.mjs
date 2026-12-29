import { dashboardPageReducer, initialDashboardPageState } from "./dashboard-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const live = { ...initialDashboardPageState.live, findings: [{ id: 1, severity: "high" }], activity: [{ seq: 9 }] };
const system = { ...initialDashboardPageState.system, assetCounts: { domain: 3 } };

test("unchanged live and system polls keep the same state", () => {
  const s = [
    { type: "liveLoaded", live },
    { type: "systemLoaded", system },
  ].reduce(dashboardPageReducer, initialDashboardPageState);
  const again = [
    { type: "liveLoaded", live: structuredClone(live) },
    { type: "systemLoaded", system: structuredClone(system) },
  ].reduce(dashboardPageReducer, s);
  assert.equal(again, s);
});

test("a poll that changes one nested field updates it", () => {
  const s = dashboardPageReducer(initialDashboardPageState, { type: "liveLoaded", live });
  const next = structuredClone(live);
  next.findings[0].severity = "low";
  assert.equal(dashboardPageReducer(s, { type: "liveLoaded", live: next }).live.findings[0].severity, "low");
});

test("a source that did not answer keeps its data; its status changes", () => {
  const loaded = dashboardPageReducer(initialDashboardPageState, { type: "liveLoaded", live });
  const partial = dashboardPageReducer(loaded, { type: "liveLoaded", live: { activity: [] } });
  assert.deepEqual(partial.live.findings, live.findings);
  const failed = dashboardPageReducer(partial, {
    type: "readsChanged",
    reads: { findings: { ok: false, error: "x", at: 1 } },
  });
  assert.equal(failed.reads.findings.ok, false);
  // Another company: its findings are unknown, not the previous company's.
  const other = dashboardPageReducer(failed, { type: "companyChanged" });
  assert.deepEqual(other.live.findings, []);
  assert.equal(other.reads.findings, undefined);
});
