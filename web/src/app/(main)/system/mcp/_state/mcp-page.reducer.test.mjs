import { argsToText, argsWarnings, envToText, parseArgs, parseEnv } from "./mcp-page.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("an argument with spaces survives any number of saves", () => {
  let args = ["C:\\Program Files\\x", "-y", " padded ", "", "two\nlines"];
  const stored = [...args];
  for (let i = 0; i < 3; i++) args = parseArgs(argsToText(args), args);
  assert.deepEqual(args, stored);
  assert.deepEqual(parseArgs("-y\r\nC:\\Program Files\\x\n\n"), ["-y", "C:\\Program Files\\x"]);
  assert.deepEqual(parseArgs(""), []);
});

test("an environment line without = is refused by number, never dropped or echoed", () => {
  assert.deepEqual(parseEnv("A=1\n\nAuthorization Bearer x"), { badLine: 3 });
  assert.deepEqual(parseEnv("Authorization Bearer x"), { badLine: 1 });
  assert.deepEqual(parseEnv("=value"), { badLine: 1 });
  assert.deepEqual(parseEnv("A = b=c \n"), { env: { A: "b=c" } });
  const stored = { KEY: "line one\nline two", PAD: " x " };
  assert.deepEqual(parseEnv(envToText(stored), stored), { env: stored });
});

test("a name with spaces or a colon is refused, whatever follows the =", () => {
  assert.deepEqual(parseEnv("Authorization: Bearer dG9rZW4="), { badLine: 1 });
  assert.deepEqual(parseEnv("A=1\nCookie: session=abc"), { badLine: 2 });
  assert.deepEqual(parseEnv("X:Y=1"), { badLine: 1 });
  assert.deepEqual(parseEnv("Authorization=Bearer dG9rZW4="), { env: { Authorization: "Bearer dG9rZW4=" } });
});

test("a change that loses or pads an argument is announced", () => {
  const stored = ["--header", "", "two\nlines"];
  assert.deepEqual(argsWarnings(argsToText(stored), stored), { lossy: false, padded: false });
  assert.deepEqual(argsWarnings(`${argsToText(stored)}\n-v`, stored), { lossy: true, padded: false });
  assert.deepEqual(argsWarnings("-y \r\nx", ["-y"]), { lossy: false, padded: true });
  assert.deepEqual(argsWarnings("-y\r\n\n"), { lossy: false, padded: false });
});
