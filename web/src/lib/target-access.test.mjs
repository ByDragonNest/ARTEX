import assert from "node:assert/strict";
import test from "node:test";

const { exemptionRemovalWarning, remainingLines, remainingSummary, revocationNotice } = await import(
  "@/lib/target-access"
);

const nothing = {
  pin_ports: [],
  scope: false,
  exemption: false,
  network: false,
  sandbox_off: false,
  gate_off: false,
  unread: [],
};

test("the confirmation says what a revocation does not close", () => {
  assert.match(revocationNotice(), /not to those in progress.*remove the row from Test scope/);
});

test("what remains is named", () => {
  assert.deepEqual(remainingLines(nothing), ["Nothing else approves this host: ARTEX will ask again."]);
  const lines = remainingLines({ ...nothing, pin_ports: [0], scope: true, exemption: true, network: true }).join("\n");
  for (const want of ["on port: all", "approved scope", "has an exemption", "network stays open"]) {
    assert.ok(lines.includes(want), want);
  }
  assert.ok(!lines.includes("Nothing else"));
});

test("an unread check never says that nothing remains", () => {
  const lines = remainingLines({ ...nothing, unread: ["scope"] });
  assert.deepEqual(lines, ["Not everything could be checked: the host may still be reachable."]);
});

test("with the gate off nothing says ARTEX will ask again", () => {
  assert.deepEqual(remainingLines({ ...nothing, gate_off: true }), [
    "The target gate is off: these approvals have no effect now.",
  ]);
});

test("a revocation without a dialog still says what remains", () => {
  assert.match(remainingSummary({ ...nothing, scope: true, network: true }), /approved scope.*network stays open/);
});

test("removing an exemption says what it stops", () => {
  assert.match(exemptionRemovalWarning(), /every task and chat.*commands are cancelled.*browser is closed/);
});
