// What the UI knows about one polled source. A source without a status has not
// answered yet. "Zero", "none", "off" and "not configured" may only be shown
// for a source whose latest read succeeded (D-26).
export type ReadStatus = { ok: true } | { ok: false; error: string; at: number | null };

export const READ_OK: ReadStatus = { ok: true };

export function readFailed(error: unknown, at: number | null): ReadStatus {
  return { ok: false, error: error instanceof Error ? error.message : String(error), at };
}

export const isCurrent = (read: ReadStatus | undefined): boolean => read?.ok === true;

// combineReads is the status of a value built from several sources: a failed one
// wins (with the oldest data time), then one that has not answered.
export function combineReads(...reads: (ReadStatus | undefined)[]): ReadStatus | undefined {
  const failed = reads.filter((r): r is Exclude<ReadStatus, { ok: true }> => r !== undefined && !r.ok);
  if (failed.length > 0) {
    const at = failed.some((r) => r.at === null) ? null : Math.min(...failed.map((r) => r.at as number));
    return { ok: false, error: failed[0].error, at };
  }
  return reads.some((r) => r === undefined) ? undefined : READ_OK;
}

type Sources = Record<string, () => Promise<unknown>>;
type Values<S extends Sources> = { [K in keyof S]?: Awaited<ReturnType<S[K]>> };

// readSources reads every source on its own, so one failure hides only its own
// panel. lastOk keeps when each source last answered, across polls.
export async function readSources<S extends Sources>(
  sources: S,
  lastOk: Map<string, number>,
  now: () => number = Date.now,
): Promise<{ values: Values<S>; reads: Partial<Record<keyof S, ReadStatus>> }> {
  const names = Object.keys(sources) as (keyof S & string)[];
  const settled = await Promise.allSettled(names.map((name) => sources[name]()));
  const values: Values<S> = {};
  const reads: Partial<Record<keyof S, ReadStatus>> = {};
  settled.forEach((result, i) => {
    const name = names[i];
    if (result.status === "fulfilled") {
      lastOk.set(name, now());
      values[name] = result.value as Values<S>[typeof name];
      reads[name] = READ_OK;
    } else {
      reads[name] = readFailed(result.reason, lastOk.get(name) ?? null);
    }
  });
  return { values, reads };
}
