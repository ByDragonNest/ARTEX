import assert from "node:assert/strict";
import test from "node:test";

const egress = await import("@/lib/egress");

test("a plain direct route needs no notice; anything else does", () => {
  assert.equal(egress.networkNeedsNotice(undefined, undefined), false);
  assert.equal(egress.networkNeedsNotice({ mode: "direct" }, { status: "applied" }), false);
  assert.equal(egress.networkNeedsNotice({ mode: "direct", notes: ["sandbox_off"] }), true);
  assert.equal(egress.networkNeedsNotice({ mode: "proxy", notes: null }), true);
  assert.equal(egress.networkNeedsNotice({ mode: "direct" }, { status: "failed" }), true);
  assert.equal(egress.networkNeedsNotice(undefined, { status: "closed", closed_by: "rule 3" }), true);
});

test("exact domains are claimed only when the server reports a current runner", () => {
  assert.equal(egress.exactDomainsSupported(undefined), false);
  assert.equal(egress.exactDomainsSupported({ mode: "proxy", exact_domains: false }), false);
  assert.equal(egress.exactDomainsSupported({ mode: "proxy", exact_domains: true }), true);
});

test("the Docker Desktop host is recognized, look-alikes are not", () => {
  for (const value of ["host.docker.internal", "http://HOST.docker.internal:8787/x", "ping 192.168.65.254."]) {
    assert.equal(egress.namesDockerHost(value), true, value);
  }
  assert.equal(egress.namesDockerHost({ command: "curl 192.168.65.254:80" }), true);
  for (const value of ["host.docker.internal.example.com", "192.168.65.2540", "1192.168.65.254", undefined]) {
    assert.equal(egress.namesDockerHost(value), false, String(value));
  }
});

test("a revocation is read, flagged and merged per task", () => {
  assert.equal(egress.revocationOf({ ok: true }), null);
  assert.equal(egress.revocationOf(undefined), null);
  assert.equal(egress.revocationOf({ revocation: { tasks: null, pending: 0 } }), null);
  assert.deepEqual(egress.revocationOf({ revocation: { pending: 2 } }), { tasks: [], pending: 2 });
  const first = { tasks: [{ task_id: "1", status: "failed" }], pending: 0 };
  assert.equal(egress.revocationNeedsAttention(first), true);
  assert.equal(egress.revocationNeedsAttention({ tasks: [{ task_id: "1", status: "applied" }], pending: 0 }), false);
  const merged = egress.mergeRevocations(first, {
    tasks: [
      { task_id: "1", status: "closed" },
      { task_id: "2", status: "stopped" },
    ],
    pending: 1,
  });
  assert.deepEqual(
    merged.tasks.map((task) => `${task.task_id}:${task.status}`),
    ["1:closed", "2:stopped"],
  );
  assert.equal(merged.pending, 1);
});

test("the direct egress confirmation fails closed and keeps the request body", async () => {
  assert.equal(await egress.askDirectEgress(), false);
  egress.setDirectEgressAsker(() => Promise.resolve(true));
  assert.equal(await egress.askDirectEgress(), true);
  egress.setDirectEgressAsker(null);
  assert.deepEqual(JSON.parse(egress.withDirectConfirm('{"action":"resume"}')), {
    action: "resume",
    confirm_direct_egress: true,
  });
  assert.deepEqual(JSON.parse(egress.withDirectConfirm(undefined)), { confirm_direct_egress: true });
});

test("a pending revocation keeps the notice up and only a rule is blamed", () => {
  assert.equal(egress.networkNeedsNotice({ mode: "direct" }, { status: "pending", maybe_open: true }), true);
  assert.equal(egress.networkNeedsNotice({ mode: "direct" }, { status: "pending", maybe_open: false }), false);
  assert.equal(egress.closedByLabel("invalid network rule: deny rule 3").includes("invalid rule"), true);
  assert.equal(egress.closedByLabel("the global proxy setting is not usable").includes("invalid rule"), false);
});

test("two notes change what the mode says and are not repeated", () => {
  const partial = egress.egressStateText({ mode: "partial", notes: ["sandbox_off", "proxy_invalid"] });
  assert.match(partial.mode, /not valid/);
  assert.deepEqual(partial.notes, ["sandbox_off"]);
  const gone = egress.egressStateText({ mode: "blocked_runner", notes: ["runner_unreachable"] });
  assert.match(gone.mode, /not reachable/);
  assert.deepEqual(gone.notes, []);
  assert.match(egress.egressStateText({ mode: "blocked_runner" }).mode, /too old/);
});

test("pending tasks are followed until they settle, and reported if they never do", async () => {
  const tasks = ["1", "2", "3", "4", "5"].map((task_id) => ({
    task_id,
    status: task_id === "4" ? "applied" : "pending",
    ...(task_id === "5" ? { maybe_open: false } : {}),
  }));
  const answers = { 1: ["pending", "failed"], 2: ["applied"], 3: [], 5: [] };
  const reported = [];
  let waits = 0;
  await egress.watchPending(
    tasks,
    async (id) => {
      const status = answers[id].shift();
      if (!status && id === "3") throw new Error("unreachable");
      return { status };
    },
    (task) => reported.push(`${task.task_id}:${task.status}`),
    async () => ++waits > 0,
  );
  assert.deepEqual(reported, ["1:failed", "3:pending"]);
  assert.equal(waits, egress.PENDING_CHECKS);
  await egress.watchPending(
    tasks,
    () => assert.fail("read after giving up"),
    () => assert.fail("report after giving up"),
    async () => false,
  );
});
