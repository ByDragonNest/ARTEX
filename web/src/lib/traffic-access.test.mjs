import { exchangeOwnerLabel, hostsContaining } from "./traffic-access.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

test("owner of an exchange", () => {
  const tasks = [
    { id: "1", name: "Alpha", description: "d" },
    { id: "2", description: "a\u202eb" },
  ];
  assert.equal(exchangeOwnerLabel(undefined, tasks), "Unassigned");
  assert.equal(exchangeOwnerLabel("retest-7", tasks), "Retest traffic");
  assert.equal(exchangeOwnerLabel("1", tasks), "Alpha");
  assert.equal(exchangeOwnerLabel("2", tasks), "a⟨U+202E⟩b");
  assert.equal(exchangeOwnerLabel("9", tasks), "#9");
});

test("hosts matching the filter are matched literally", () => {
  const hosts = ["a_b.example", "axb.example", "Shop.it", "eshop.it"].map((host) => ({ host }));
  assert.deepEqual(hostsContaining(hosts, "a_b"), ["a_b.example"]);
  assert.deepEqual(hostsContaining(hosts, "a%"), []);
  assert.deepEqual(hostsContaining(hosts, "shop.IT"), ["Shop.it", "eshop.it"]);
  assert.deepEqual(hostsContaining(hosts, "  "), []);
});

// R7B-12: what the restore error tells the operator to do exists in the panel.
test("one exchange can be deleted from its detail panel, after a confirmation", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  const base = "../app/(main)/function/traffic/";
  assert.ok(read(`${base}page.tsx`).includes("<DeleteExchangeButton"), "no button on the panel");
  const button = read(`${base}_components/delete-exchange-button.tsx`);
  assert.equal(button.split("trafficDeleteExchange").length, 2);
  assert.ok(
    button.indexOf("onClick={() => setOpen(true)}") > 0 && button.includes("AlertDialogAction"),
    "no confirmation",
  );
});
