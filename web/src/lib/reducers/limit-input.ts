/**
 * Reads a limit typed in a form field, where 0 means "no limit". `undefined` is an
 * empty field: send nothing and keep what is saved, never turn it into 0. `null` is
 * not a whole number of 0 or more.
 */
export function parseLimit(raw: string): number | null | undefined {
  const text = raw.trim();
  if (text === "") return undefined;
  const value = Number(text);
  return /^\d+$/.test(text) && Number.isSafeInteger(value) ? value : null;
}
