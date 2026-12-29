// The write-ask-repeat loop behind useBroadScopeConfirm.

export type BroadScopeQuestion = { value: string; reason: string; narrower?: string };

// runBroadScopeWrite runs a scope write and, when the server answers that the
// value is broad, asks and repeats it with every value confirmed so far. It
// resolves to false when the operator declines; other errors are thrown.
// narrow, when given, writes the value as typed instead of the wider one.
export async function runBroadScopeWrite(
  ask: (question: BroadScopeQuestion) => Promise<boolean | "narrow">,
  write: (confirm?: string) => Promise<unknown>,
  narrow?: (value: string, confirm?: string) => Promise<unknown>,
): Promise<boolean> {
  const confirmed: string[] = [];
  for (;;) {
    try {
      await write(confirmed.length > 0 ? confirmed.join(" ") : undefined);
      return true;
    } catch (e) {
      const broad = (e as { confirm?: BroadScopeQuestion }).confirm;
      if (!broad || confirmed.includes(broad.value)) throw e;
      const ok = await ask({ ...broad, narrower: narrow ? broad.narrower : undefined });
      if (!ok) return false;
      const typed = broad.narrower;
      if (ok === "narrow" && narrow && typed) return runBroadScopeWrite(ask, (c) => narrow(typed, c));
      confirmed.push(broad.value);
    }
  }
}
