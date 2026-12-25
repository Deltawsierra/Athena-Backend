// What a route of the backend answered, in its own words.

const textOf = (value: unknown): string => (typeof value === "string" ? value.trim() : "");

/** The reason in an answer: its `error` and its `detail`. An answer that holds neither is
 * said to give none, never quoted: it may be a page from something in between. */
export function routeSaid(status: number, text: string): string {
  let body: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object") body = parsed as Record<string, unknown>;
  } catch {
    // Not the route's own answer: it answers JSON.
  }
  const words = Array.from(new Set([textOf(body.error), textOf(body.detail)].filter(Boolean)));
  return words.length > 0 ? words.join(" ") : `The backend answered ${status} and gave no reason.`;
}
