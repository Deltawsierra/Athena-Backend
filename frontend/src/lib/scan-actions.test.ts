// A scan that may be running can be stopped, and one whose outcome is unknown can be asked
// about. Run: npm test (node --test; Node 22.6 or later runs TypeScript directly).
//
// The answers read here are the routes' own (tests/fixtures/console/).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { mayBeRunning } from "./scan-actions.ts";
import { scansPage } from "./scan-history.ts";
import { routeSaid } from "./route-said.ts";

const text = (name: string) => readFileSync(new URL(`../../../tests/fixtures/console/${name}.json`, import.meta.url), "utf8");
const PAGE = readFileSync(new URL("../pages/pentest.tsx", import.meta.url), "utf8");
const scans = ["scans-page-1", "scans-page-2"].flatMap((name, i) => scansPage(JSON.parse(text(name)), i + 1).scans);
const inState = (status: string) => scans.find((scan) => scan.status === status)!;
/** The source of the component `name`. */
const component = (name: string) => PAGE.slice(PAGE.indexOf(`function ${name}(`)).split(/\n}\n/)[0];

test("Stop is offered on every scan that may be running, and wherever a Stop is still owed", () => {
  assert.deepEqual(scans.filter(mayBeRunning).map((scan) => scan.status), ["pending", "unknown"]);
  assert.ok(mayBeRunning({ ...inState("failed"), stop: "owed" }));
  // A state this page does not know, or a row it cannot read, is no reason to withhold one.
  assert.ok(mayBeRunning({ ...inState("completed"), status: "resting" }));
  assert.ok(mayBeRunning({ ...inState("completed"), status: "", unreadable: "no status" }));
});

test("Stop is never held back: not by a role, a wait or another request", () => {
  const stop = component("StopButton");
  assert.match(PAGE, /`\/api\/pentest\/scans\/\$\{scanId\}\/stop\/`/);
  assert.doesNotMatch(stop, /disabled|role|confirm|asking/i);
  assert.match(PAGE, /mayBeRunning\(scan\) && <StopButton/);
});

test("what a Stop came to is said as the route says it", () => {
  const said = routeSaid(202, text("scan-stop-202"));
  assert.match(said, /^Stop owed: Owed, not delivered\. This scan's launch answer was lost/);
});
