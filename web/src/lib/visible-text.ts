// Operators approve what they read, so characters that are invisible or reorder
// the surrounding text are shown as ⟨U+XXXX⟩. Display only: what is copied or
// sent to the server stays untouched.

// C0/C1 controls (except tab and newline), soft hyphen, bidi marks, embeddings,
// overrides and isolates, zero-width characters, line separators, BOM and tags.
const HIDDEN =
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the purpose.
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

function escapeChar(char: string): string {
  return `⟨U+${(char.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}⟩`;
}

export function visibleText(text: string): string {
  return text.replace(HIDDEN, escapeChar);
}

// hasHiddenText looks through strings, arrays and objects (keys included). It
// checks the raw values: JSON.stringify would escape some of them first.
export function hasHiddenText(value: unknown): boolean {
  if (typeof value === "string") return value.search(HIDDEN) >= 0;
  if (value === null || typeof value !== "object") return false;
  return Object.entries(value).some(([key, item]) => hasHiddenText(key) || hasHiddenText(item));
}
