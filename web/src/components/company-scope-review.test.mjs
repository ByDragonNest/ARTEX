import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import test from "node:test";

const { ScopeBadges, ScopeKeptTasks, ScopeProposals, ScopeRemovalTasks } = await import(
  "@/components/company-scope-review"
);
const { approvedScopeRules, companyScopeValueText, frozenScopeTasks, rebaseScopeText, scopeValue } = await import(
  "@/lib/company-scope-review"
);

const noop = () => undefined;
const row = (extra = {}) => ({ id: 1, company_id: 1, kind: "domain", domain: "evil.com", raw: "evil.com", ...extra });
const spoof = row({ raw: "https://banca.it@evil.com", reason: "the bank‮" });

test("the normalized value leads; raw and reason are only a detail", () => {
  const badges = renderToStaticMarkup(createElement(ScopeBadges, { rows: [spoof] }));
  assert.match(badges, /evil\.com/);
  assert.doesNotMatch(badges, /banca\.it/);

  const list = renderToStaticMarkup(createElement(ScopeProposals, { rows: [spoof], choices: {}, onChoose: noop }));
  assert.match(list, /Proposals \(agents or ScopeSentry\)/);
  assert.ok(list.indexOf(">evil.com<") < list.indexOf("<details"));
  assert.ok(list.indexOf("banca.it") > list.indexOf("<details"));
  assert.match(list, /⟨U\+202E⟩/);
});

test("a rule without a state is a proposal and never reaches the textarea", () => {
  const rows = [row(), row({ id: 2, kind: "ip", domain: undefined, net: "192.0.2.7/32", approved: true })];
  assert.deepEqual(approvedScopeRules(rows), [{ kind: "ip", value: "192.0.2.7" }]);
  assert.match(renderToStaticMarkup(createElement(ScopeBadges, { rows: [rows[0]] })), /proposal/);
});

test("ICP filings and keywords say they do not open the network", () => {
  const icp = row({ kind: "icp", domain: undefined, value: "icp1", approved: true });
  assert.equal(scopeValue(icp), "icp1");
  assert.match(renderToStaticMarkup(createElement(ScopeBadges, { rows: [icp] })), /does not open the network/);
  assert.doesNotMatch(renderToStaticMarkup(createElement(ScopeBadges, { rows: [row()] })), /does not open/);
});

test("reloading compares what a line means, not how it was typed", () => {
  const domain = (id, value) => ({ id, company_id: 1, kind: "domain", domain: value, raw: value, approved: true });
  const read = (value) => ({ kind: "domain", domain: value });
  const before = [domain(1, "a.com"), domain(2, "b.com")];
  const after = [domain(1, "a.com"), domain(3, "c.com")];
  // The server reads all three spellings as b.com, which someone else removed.
  for (const typed of ["https://b.com/", "*.b.com", "B.com"]) {
    const next = rebaseScopeText(`a.com\n${typed}\nmine.com`, ["a.com", "b.com", "mine.com"].map(read), before, after);
    assert.deepEqual(next, { text: "a.com\nmine.com\nc.com", added: ["c.com"], removed: ["b.com"] });
  }
  // A keyword with the same text as a removed domain is another rule.
  const keyword = rebaseScopeText("b.com", [{ kind: "keyword", value: "b.com" }], before, after);
  assert.equal(keyword.text, "b.com\nc.com");
  assert.throws(() => rebaseScopeText("b.com", [], before, after));
});

test("the company summary shows the normalized value and marks proposals", () => {
  assert.equal(companyScopeValueText(spoof), "evil.com (proposal)");
  assert.equal(companyScopeValueText(row({ approved: true, raw: "https://banca.it@evil.com" })), "evil.com");
});

test("tasks that keep a removed entry are named and linked", () => {
  const tasks = frozenScopeTasks([
    { task_id: 9, task_name: "late", finished: false, kind: "domain", value: "gone.com" },
  ]);
  const html = renderToStaticMarkup(createElement(ScopeKeptTasks, { tasks }));
  assert.match(html, /href="\/function\/tasks\/detail\/?\?id=9&amp;tab=overview"[^>]*>#9 late</);
  assert.match(html, /gone\.com/);
});

test("every task holding a removed entry is listed, preselected, finished ones too", () => {
  const entry = (task_id, finished, value = "gone.com") => ({
    task_id,
    task_name: `task ${task_id}`,
    finished,
    kind: "domain",
    value,
  });
  const tasks = frozenScopeTasks([entry(3, false), entry(3, false, "gone2.com"), entry(4, true)]);
  assert.deepEqual(
    tasks.map((task) => [task.id, task.entries.length]),
    [
      [3, 2],
      [4, 1],
    ],
  );
  const html = renderToStaticMarkup(
    createElement(ScopeRemovalTasks, { tasks, selected: tasks.map((task) => task.id), onToggle: noop }),
  );
  assert.match(html, /Open tasks.*task 3.*Finished tasks.*task 4/);
  assert.equal(html.match(/aria-checked="true"/g).length, 2);
  assert.match(
    html,
    /Removals also apply to the running commands of the selected tasks\. Unselected tasks are not touched\./,
  );
});
