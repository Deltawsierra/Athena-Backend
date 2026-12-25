// What can be done about a scan the backend lists.
import type { ListedScan } from "./scan-history.ts";

/** The states in which the backend says a scan is over. */
const OVER = ["completed", "failed", "stopped"];

/** Whether a Stop is offered: on every scan not known to be over, one that cannot be read
 * included, and wherever a Stop is owed. A Stop of a scan that is over stops nothing, and
 * the route says so; one withheld from a scan that runs is a scan nobody can stop here. */
export function mayBeRunning(scan: ListedScan): boolean {
  return !OVER.includes(scan.status) || scan.stop === "owed";
}

/** The roles POST scans/<uuid>/reconcile/ allows. A test of the backend asks the route. */
export const ASKING_ROLES: readonly string[] = ["admin", "analyst"];

/** Whether the engine can be asked what became of the scan: only where that is unknown. */
export function canAsk(scan: ListedScan, role: string | undefined): boolean {
  return scan.status === "unknown" && !scan.unreadable && ASKING_ROLES.includes(role ?? "");
}

/** What asking does, said before it is done. The route sends the launch again with its own
 * key: the engine answers one it holds, and one it never received starts then. Where a
 * Stop is owed it sends no launch, only a question. */
export function whatAskingDoes(scan: ListedScan): string {
  return scan.stop === "owed"
    ? "A Stop is owed on this scan, so asking starts nothing."
    : "If the engine never received the launch, this starts the scan now, once. It can take minutes to answer.";
}
