// Reads the report documents of report/inert_test.go with a real GFM parser:
// nothing a target wrote may become a link, an image or HTML, and no block may
// stay open over what follows.
import remarkGfm from "remark-gfm";
// biome-ignore lint/correctness/noUndeclaredDependencies: react-markdown brings it, the lockfile pins it.
import remarkParse from "remark-parse";
// biome-ignore lint/correctness/noUndeclaredDependencies: react-markdown brings it, the lockfile pins it.
import { unified } from "unified";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const parser = unified().use(remarkParse).use(remarkGfm);
const active = new Set(["html", "image", "imageReference", "link", "linkReference", "definition"]);

function* walk(node) {
  yield node;
  for (const child of node.children ?? []) yield* walk(child);
}

test("report exports keep target text inert", () => {
  const golden = new URL("../../report/testdata/inert_golden.json", import.meta.url);
  const documents = JSON.parse(readFileSync(golden, "utf8"));
  assert.ok(documents.length > 100);
  const failures = [];
  for (const [index, markdown] of documents.entries()) {
    const tree = parser.parse(markdown);
    for (const node of walk(tree)) {
      // The single-finding export links to the files of its own ZIP.
      if (!active.has(node.type) || node.url?.startsWith("evidence/")) continue;
      failures.push(`document ${index}: ${node.type} from ${JSON.stringify(markdown.slice(0, 300))}`);
      break;
    }
    const last = tree.children.at(-1);
    if (last?.type !== "paragraph" || last.children[0]?.value !== "SENTINEL") {
      failures.push(`document ${index}: a block stayed open in ${JSON.stringify(markdown.slice(-300))}`);
    }
  }
  assert.deepEqual(failures.slice(0, 15), [], `${failures.length} failures`);
});

// The ZIP carries the evidence raw: the export dialog says so before the download.
test("the export dialog warns about secrets in the evidence ZIP", () => {
  const page = readFileSync(new URL("../src/app/(main)/function/findings/page.tsx", import.meta.url), "utf8");
  const warning = page.indexOf("cookies and tokens included: check it before handing it over.");
  const condition = page.lastIndexOf('{exportDialog.format === "md-zip" && (', warning);
  assert.ok(warning > 0 && condition > 0 && warning - condition < 300, "no warning on the ZIP with evidence");
  assert.ok(warning < page.indexOf("<DialogFooter>", condition), "the warning is not inside the dialog");
});
