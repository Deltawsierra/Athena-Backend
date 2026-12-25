// The scans GET /api/pentest/scans/ lists, as the Penetration Testing page shows them.
//
// The page sends a person here before they start a scan again, so every row the backend
// answers with is an entry: one that cannot be read is shown as one that cannot be read,
// and an answer that is not a list of scans is an error, never an empty history. The
// shape is the route's own (tests/fixtures/console/).

/** One row of the list. Where `unreadable` says why, the rest is only what it does say. */
export interface ListedScan {
  uuid: string | null;
  unreadable: string | null;
  target: string;
  status: string;
  createdAt: string;
  collectedAt: string | null;
  verdict: string | null;
  verdictLabel: string | null;
  runId: string | null;
  /** What became of a Stop asked for it: owed or delivered. Null when none was. */
  stop: string | null;
  /** The backend's own words on how it ended, or why that is not known. */
  said: string | null;
}

export interface ScansPage {
  scans: ListedScan[];
  /** How many scans the backend counts in all, or null when it did not say. */
  total: number | null;
  nextPage: number | null;
}

/** A report this browser kept from a scan's answer. */
export interface KeptReport {
  id: string;
  target: string;
  date: string;
  status: string;
  findings: unknown[];
}

export interface HistoryEntry {
  key: string;
  id: string | null;
  unreadable: string | null;
  target: string;
  when: string;
  status: string;
  verdict: string | null;
  verdictLabel: string | null;
  /** How many findings the kept report holds. The list gives none, so null without one. */
  findings: number | null;
  hasReport: boolean;
  /** The backend's row, or null for a report whose scan is not among those read. */
  scan: ListedScan | null;
}

type Row = Record<string, unknown>;

const isRow = (value: unknown): value is Row =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): string | null => (typeof value === "string" && value.trim() ? value : null);
const time = (value: string): number => new Date(value).getTime();

/** What an entry cannot be read without. */
const NEEDED = ["uuid", "target_url", "status", "created_at"];

function listedScan(value: unknown): ListedScan {
  const row = isRow(value) ? value : {};
  const missing = NEEDED.filter((name) => text(row[name]) === null);
  const created = text(row.created_at) ?? "";
  if (created && Number.isNaN(time(created))) missing.push("created_at");
  return {
    uuid: text(row.uuid),
    unreadable: missing.length > 0 ? `The backend listed a scan without a ${missing.join(", ")} this page can read.` : null,
    target: text(row.target_url) ?? "",
    status: text(row.status) ?? "",
    createdAt: created,
    collectedAt: text(row.collected_at),
    verdict: text(row.verdict),
    verdictLabel: text(row.verdict_label),
    runId: text(row.engine_run_id),
    stop: isRow(row.stop) ? text(row.stop.state) : null,
    said: text(row.error_message),
  };
}

/** Page `page` of the scans list, as the route answered it. */
export function scansPage(answer: unknown, page: number): ScansPage {
  if (!isRow(answer) || !Array.isArray(answer.results)) {
    throw new Error("The backend's answer is not a scans list this page can read.");
  }
  return {
    scans: answer.results.map(listedScan),
    total: typeof answer.count === "number" ? answer.count : null,
    nextPage: answer.next ? page + 1 : null,
  };
}

/** Every scan listed and every report kept here, one entry each: the unreadable first,
 * then the newest. Where a scan has both, the backend's row says what became of it. */
export function historyOf(scans: ListedScan[], reports: KeptReport[]): HistoryEntry[] {
  const kept = new Map(reports.map((report) => [report.id, report]));
  const seen = new Set<string>();
  const named = new Set<string>();
  const entries: HistoryEntry[] = [];
  scans.forEach((scan, index) => {
    // Listed twice when a new scan moves the pages between two reads. Two rows that
    // cannot be read are never taken for one another.
    const once = scan.unreadable === null && scan.uuid !== null ? scan.uuid : `unreadable-${index}`;
    if (seen.has(once)) return;
    seen.add(once);
    if (scan.uuid !== null) named.add(scan.uuid);
    const report = scan.uuid === null ? undefined : kept.get(scan.uuid);
    entries.push({
      key: once,
      id: scan.uuid,
      unreadable: scan.unreadable,
      target: scan.target,
      when: scan.createdAt,
      status: scan.status,
      verdict: scan.verdict,
      verdictLabel: scan.verdictLabel,
      findings: report ? report.findings.length : null,
      hasReport: report !== undefined,
      scan,
    });
  });
  for (const report of reports) {
    if (named.has(report.id)) continue;
    named.add(report.id);
    entries.push({
      key: report.id,
      id: report.id,
      unreadable: null,
      target: report.target,
      when: report.date,
      status: report.status,
      verdict: null,
      verdictLabel: null,
      findings: report.findings.length,
      hasReport: true,
      scan: null,
    });
  }
  const place = (entry: HistoryEntry) => (entry.unreadable ? Infinity : time(entry.when) || 0);
  return entries.sort((a, b) => (place(a) === place(b) ? 0 : place(b) - place(a)));
}

/** The state the backend gives a scan, and since when it says so. A pending scan has been
 * pending since it was launched; the list says when another state was recorded only for a
 * scan collected after its launch had answered. */
export function stateOf(scan: ListedScan, shown: (value: string) => string): string {
  if (scan.status === "pending") return `pending since ${shown(scan.createdAt)}`;
  if (scan.collectedAt) return `${scan.status}, recorded ${shown(scan.collectedAt)}`;
  return `${scan.status}; launched ${shown(scan.createdAt)}`;
}

/** What a launch answered 202 says: its scan has not ended, or whether it started is not
 * known. In the backend's words, with what to do next. */
export function launchTold(answer: unknown): { id: string | null; notice: string } {
  const row = isRow(answer) ? answer : {};
  const id = text(row.scan_id);
  const status = text(row.status) ?? "in a state it does not name";
  const detail = text(row.detail);
  const reconcile = text(row.reconcile);
  const next =
    status === "unknown"
      ? ` Do not start it again: reconcile it first${reconcile ? ` (POST ${reconcile})` : ""}.`
      : " Look for it in the scans list (History) before you start it again.";
  return {
    id,
    notice:
      `${id ? `Scan ${id}` : "The backend took this scan and does not name the scan it made: it"} is ${status}` +
      `${detail ? `: ${detail}` : "."} No findings are in, so no report is shown.${next}`,
  };
}

/** Which scans the list held, and when the newest of them was launched. */
export interface ListedBefore {
  ids: ReadonlySet<string>;
  newest: number;
}

export function listedNow(scans: ListedScan[]): ListedBefore {
  const readable = scans.filter((scan) => !scan.unreadable);
  return {
    ids: new Set(readable.flatMap((scan) => scan.uuid ?? [])),
    newest: Math.max(-Infinity, ...readable.map((scan) => time(scan.createdAt))),
  };
}

/** The scans launched since the list held `before`, by the backend's own times; none
 * where it had not been read, since nothing in it can then be called new. */
export function appearedSince(before: ListedBefore | null, scans: ListedScan[]): ListedScan[] {
  if (before === null) return [];
  return scans.filter(
    (scan) => !scan.unreadable && !before.ids.has(scan.uuid ?? "") && time(scan.createdAt) >= before.newest,
  );
}
