// Data a page shows that this backend may not serve.
//
// The Dashboard, Attack Paths and Investigations pages and the news ticker read routes of
// their own. Where the backend has no such route, refuses it or does not answer, the page
// says so: a figure nobody measured is never shown as if it were one.

/** What the backend answered: the data, or that it served none (`status` null: no answer). */
export type PageData = { served: true; data: unknown } | { served: false; status: number | null };

/** As much of a fetch answer as this reads. */
interface Answer {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

/** Read `url`. Never throws: an answer that is not a 2xx, or whose body cannot be read, is not served. */
export async function readPageData(
  url: string,
  send: (url: string) => Promise<Answer> = (path) => fetch(path, { credentials: "include" }),
): Promise<PageData> {
  let status: number | null = null;
  try {
    const answer = await send(url);
    status = answer.status;
    if (!answer.ok) return { served: false, status };
    return { served: true, data: await answer.json() };
  } catch {
    return { served: false, status };
  }
}

/** What the page says about data it was not given; null when it was, or is still being read. */
export function notServed(answer: PageData | undefined): string | null {
  if (answer === undefined || answer.served) return null;
  const why =
    answer.status === 404
      ? "This backend does not serve this page's data (404)."
      : answer.status === null
        ? "The backend did not answer when asked for this page's data."
        : `The backend gave no data this page can read (${answer.status}).`;
  return `${why} The zeros, empty panels and examples below are not measurements.`;
}

/** The ticker's lines: the feed's headlines, or one line saying why there are none. */
export function headlines(answer: PageData | undefined): string[] {
  if (answer === undefined) return ["Reading the news feed..."];
  if (!answer.served) return ["The news feed could not be read, so no headlines are shown."];
  const items = Array.isArray(answer.data)
    ? answer.data.filter((item): item is string => typeof item === "string" && item.trim() !== "")
    : [];
  return items.length > 0 ? items : ["The news feed has no headlines."];
}
