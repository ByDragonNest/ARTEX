// latest hands out tickets: a ticket says whether nothing newer was started, so
// that an answer to an outdated request is dropped.
export function latest(): () => () => boolean {
  let count = 0;
  return () => {
    const mine = ++count;
    return () => mine === count;
  };
}
