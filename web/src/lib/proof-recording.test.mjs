import { exceptionState, passthroughReason, proofReason, proposalTargets, recentWindows } from "./proof-recording.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("bulk confirm takes only selected own findings with a proposal, once", () => {
  const proposal = { retest_id: 1 };
  const findings = [
    { finding_id: "1", retest_proposal: proposal },
    { finding_id: "1", retest_proposal: proposal },
    { finding_id: "2" },
    { finding_id: "3", retest_proposal: proposal },
    { finding_id: "4", retest_proposal: proposal, inherited: true },
  ];
  assert.deepEqual(
    proposalTargets(findings, new Set(["1", "2", "4"])).map((f) => f.finding_id),
    ["1"],
  );
});

test("recent windows keep the open ones and drop the old ones", () => {
  const now = 1_000_000_000;
  const at = now / 1000;
  const windows = [{ id: 1, ends_at: 0 }, { id: 2 }, { id: 3, ends_at: at - 60 }, { id: 4, ends_at: at - 100_000 }];
  assert.deepEqual(
    recentWindows(windows, now).map((w) => w.id),
    [1, 2, 3],
  );
});

test("exception state", () => {
  const now = Date.parse("2026-01-02T00:00:00Z");
  assert.equal(exceptionState({ expires_at: null, revoked_at: null }, now), "active");
  assert.equal(exceptionState({ expires_at: "2026-01-01T00:00:00Z", revoked_at: null }, now), "expired");
  assert.equal(exceptionState({ expires_at: null, revoked_at: "2026-01-01T00:00:00Z" }, now), "revoked");
  const at = "2026-01-01T00:00:00Z";
  assert.equal(exceptionState({ expires_at: at, revoked_at: at }, now), "expired");
});

test("an unknown window reason shows its hidden characters", () => {
  assert.equal(passthroughReason("x\u202e"), "x⟨U+202E⟩");
});

test("an unknown proof reason is shown as sent, hidden characters visible", () => {
  assert.equal(proofReason("new reason\u202e"), "new reason⟨U+202E⟩");
});
