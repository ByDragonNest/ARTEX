import { addressChanged, initialSyncWorkbenchState, syncWorkbenchReducer } from "./sync-workbench.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialSyncWorkbenchState) => actions.reduce(syncWorkbenchReducer, state);

test("select-all toggles between this page's rows and nothing; reload drops the selection", () => {
  const all = reduce([
    { type: "selection/toggled", id: "a" },
    { type: "allRowsToggled", ids: ["a", "b"] },
  ]);
  assert.deepEqual([...all.selection], ["a", "b"]);
  assert.equal(syncWorkbenchReducer(all, { type: "allRowsToggled", ids: ["a", "b"] }).selection.size, 0);
  const reloading = syncWorkbenchReducer(all, { type: "listLoadStarted" });
  assert.equal(reloading.selection.size, 0);
  assert.equal(reloading.list.loading, true);
});

test("a new address asks for the key again; a trailing slash or host case does not", () => {
  const stored = "http://Scope.example:8082/mcp";
  assert.equal(addressChanged(stored, "http://scope.example:8082/mcp/"), false);
  assert.equal(addressChanged(stored, "https://scope.example:8082/mcp"), true);
  assert.equal(addressChanged(stored, "http://scope.example:8083/mcp"), true);
  assert.equal(addressChanged(stored, "http://other.example:8082/mcp"), true);
  assert.equal(addressChanged(undefined, "http://scope.example/mcp"), false);
});
