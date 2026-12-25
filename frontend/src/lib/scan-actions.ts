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
