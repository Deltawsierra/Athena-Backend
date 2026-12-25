// What a route of the backend answered, in its own words.

const textOf = (value: unknown): string => (typeof value === "string" ? value.trim() : "");

/** What an answer says: its `error`, its `detail` and what became of a Stop. One that holds
 * none of them is said to give no reason, never quoted: it may be a page from something in
 * between. */
export function routeSaid(status: number, text: string): string {
  let body: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed !== null && typeof parsed === "object") body = parsed as Record<string, unknown>;
  } catch {
    // Not the route's own answer: it answers JSON.
  }
  const stop = (body.stop ?? {}) as Record<string, unknown>;
  const stopped = textOf(stop.detail) && `Stop ${textOf(stop.state)}: ${textOf(stop.detail)}`;
  const words = Array.from(new Set([textOf(body.error), textOf(body.detail), stopped].filter(Boolean)));
  return words.length > 0 ? words.join(" ") : `The backend answered ${status} and gave no reason.`;
}
