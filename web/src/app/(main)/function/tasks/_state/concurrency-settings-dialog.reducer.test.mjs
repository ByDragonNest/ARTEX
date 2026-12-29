import assert from "node:assert/strict";
import test from "node:test";

const { concurrencySettingsDialogReducer: reduce, initialConcurrencySettingsDialogState: initial } = await import(
  "./concurrency-settings-dialog.reducer.ts"
);

test("Save is possible only after the settings were read for this opening", () => {
  const opened = reduce(initial, { type: "openChanged", open: true });
  assert.equal(opened.loaded, false);
  // A failed read finishes the request without loading anything.
  const failed = reduce(reduce(opened, { type: "request/started", key: "load" }), {
    type: "request/finished",
    key: "load",
  });
  assert.equal(failed.loaded, false);
  const loaded = reduce(opened, { type: "settingsLoaded", form: { enabled: true, limit: "2" } });
  assert.equal(loaded.loaded, true);
  const reopened = reduce(reduce(loaded, { type: "openChanged", open: false }), { type: "openChanged", open: true });
  assert.equal(reopened.loaded, false);
});
