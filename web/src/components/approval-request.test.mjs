import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { ApprovalLoadError, ApprovalRequest, InterceptDecisionButtons } = await import("@/components/approval-request");
const { canAllow, initialInterceptCardState, interceptCardReducer } = await import(
  "@/components/_state/intercept-card.reducer"
);

const noop = () => undefined;
const pending = (extra = {}) => ({
  id: 4,
  agent_name: "worker",
  tool_name: "Bash",
  tool_input: { command: "ls" },
  status: "pending",
  reason: "needs a human",
  created_at: "",
  ...extra,
});
const reduce = (...actions) => actions.reduce(interceptCardReducer, initialInterceptCardState);
const buttons = (state) =>
  renderToStaticMarkup(
    createElement(InterceptDecisionButtons, {
      allowDisabled: !canAllow(state, 4),
      denyDisabled: false,
      onAllow: noop,
      onDeny: noop,
    }),
  ).match(/<button[^>]*>/g);
const disabled = (tag) => / disabled=""/.test(tag);

test("Allow stays off until the request being approved has loaded; Deny stays on", () => {
  // The activity detail is loaded, the approval row is not.
  const failed = reduce(
    { type: "detailLoaded", detail: { input: { command: "ls" } } },
    { type: "approvalLoadFailed", error: "boom" },
  );
  for (const state of [initialInterceptCardState, failed]) {
    const [allow, deny] = buttons(state);
    assert.equal(disabled(allow), true);
    assert.equal(disabled(deny), false);
  }
  const error = renderToStaticMarkup(createElement(ApprovalLoadError, { error: "boom", onRetry: noop }));
  assert.match(error, /boom.*<button[^>]*>Retry details/);

  assert.equal(disabled(buttons(reduce({ type: "approvalLoaded", pending: pending() }))[0]), false);
  assert.equal(canAllow(reduce({ type: "approvalLoaded", pending: pending({ id: 5 }) }), 4), false);
  assert.equal(canAllow(reduce({ type: "approvalLoaded", pending: pending({ status: "denied" }) }), 4), false);
});

test("a 1,000 character command is shown whole, without opening anything", () => {
  const command = `${"a".repeat(1000)}; rm -rf /tmp/end-marker`;
  const html = renderToStaticMarkup(createElement(ApprovalRequest, { request: pending({ tool_input: { command } }) }));
  assert.ok(html.includes(command));
  assert.ok(html.includes("needs a human"));
});

test("hidden characters in the command and reason are coded and warned about", () => {
  const html = renderToStaticMarkup(
    createElement(ApprovalRequest, {
      request: pending({ tool_input: { command: "a\u202Eb" }, reason: "c\u202Ed" }),
    }),
  );
  assert.ok(html.includes("a⟨U+202E⟩b"));
  assert.ok(html.includes("c⟨U+202E⟩d"));
  assert.ok(!html.includes("\u202E"));
  assert.ok(html.includes('role="alert"'));
});
