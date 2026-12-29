import { initialOverviewTabState, isRerunnable, overviewTabReducer } from "./overview-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialOverviewTabState) => actions.reduce(overviewTabReducer, state);

const sampleCell = {
  surface: "https://api.example.com/v1/orders",
  risk_area: "idor_bola",
  actor: "user_a",
  state: "untested",
  updated_at: "2026-12-10T10:00:00Z",
};

const sampleReport = {
  task_mode: "coverage",
  coverage_profile: "web_api",
  coverage_risk_classes: ["idor_bola", "injection"],
  counts_by_state: { untested: 2, verified_clean: 1 },
  open_count: 2,
  total_count: 3,
  top_uncovered: [sampleCell],
};

test("frontier load and inline waive lifecycle updates report and clears editor", () => {
  const opened = reduce([
    { type: "frontierLoaded", frontier: sampleReport },
    { type: "frontierWaiveOpened", cell: sampleCell },
    { type: "frontierWaiveReasonChanged", reason: "deferred to next engagement" },
  ]);
  assert.equal(opened.data.frontier?.open_count, 2);
  assert.equal(opened.frontierWaive.cell?.risk_area, "idor_bola");
  assert.equal(opened.frontierWaive.reason, "deferred to next engagement");

  const updatedReport = {
    ...sampleReport,
    counts_by_state: { untested: 1, verified_clean: 1, waived: 1 },
    open_count: 1,
    top_uncovered: [],
  };
  const waived = reduce([{ type: "frontierWaived", frontier: updatedReport }], opened);
  assert.equal(waived.data.frontier?.open_count, 1);
  assert.equal(waived.frontierWaive.cell, null);
  assert.equal(waived.frontierWaive.reason, "");
});

test("opening a new waiver cell clears any prior frontierWaive error and closing resets state", () => {
  const failed = reduce([
    { type: "frontierWaiveOpened", cell: sampleCell },
    { type: "request/failed", key: "frontierWaive", error: "waiver reason is required" },
  ]);
  assert.equal(failed.requests.frontierWaive.error, "waiver reason is required");

  const reopened = reduce([{ type: "frontierWaiveOpened", cell: sampleCell }], failed);
  assert.equal(reopened.requests.frontierWaive.error, "");

  const closed = reduce([{ type: "frontierWaiveClosed" }], reopened);
  assert.equal(closed.frontierWaive.cell, null);
  assert.equal(closed.frontierWaive.reason, "");
});

test("a budget-cut intent can be re-run like a blocked one, an ordinary exhausted one cannot", () => {
  const intents = [
    { id: "1", state: "blocked" },
    { id: "2", state: "exhausted", cut_by_budget: true },
    { id: "3", state: "exhausted" },
  ];
  assert.deepEqual(
    intents.filter(isRerunnable).map((i) => i.id),
    ["1", "2"],
  );
  const state = { ...initialOverviewTabState, data: { ...initialOverviewTabState.data, intents } };

  const all = reduce([{ type: "blockedIntentsRerun" }], state);
  assert.deepEqual(
    all.data.intents.map((i) => i.state),
    ["open", "open", "exhausted"],
  );
  assert.equal(all.data.intents.some(isRerunnable), false);

  const one = reduce([{ type: "intentRerun", id: "2" }], state);
  assert.deepEqual(
    one.data.intents.filter(isRerunnable).map((i) => i.id),
    ["1"],
  );
});
