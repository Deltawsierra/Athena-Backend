// A scan that may be running can be stopped, and one whose outcome is unknown can be asked
// about. Run: npm test (node --test; Node 22.6 or later runs TypeScript directly).
//
// The answers read here are the routes' own (tests/fixtures/console/).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { ASKING_ROLES, canAsk, mayBeRunning, whatAskingDoes } from "./scan-actions.ts";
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

test("a scan whose outcome is unknown can be asked about, by the roles the route allows", () => {
  assert.ok(ASKING_ROLES.length > 0);
  for (const role of ASKING_ROLES) {
    assert.deepEqual(scans.filter((scan) => canAsk(scan, role)).map((scan) => scan.status), ["unknown"], role);
  }
  for (const role of ["viewer", "", undefined]) assert.ok(!scans.some((scan) => canAsk(scan, role)), `offered to ${role}`);
});

test("asking says first that it may start the scan, and that it cannot where a Stop is owed", () => {
  const unknown = inState("unknown");
  assert.match(whatAskingDoes(unknown), /never received the launch, this starts the scan now/);
  assert.match(whatAskingDoes({ ...unknown, stop: "owed" }), /starts nothing/);
  assert.doesNotMatch(whatAskingDoes({ ...unknown, stop: "owed" }), /starts the scan now/);
});

test("what the engine said is told in the route's own words", () => {
  assert.equal(
    routeSaid(202, text("reconcile-202")),
    "No answer the engine wrote came back, so whether this started anything is unknown.",
  );
  assert.equal(
    routeSaid(409, text("reconcile-409")),
    "Not sent again: the engagement no longer authorises this target. The launch's outcome stays unknown.",
  );
  assert.equal(routeSaid(200, text("reconcile-200")), "The scan is completed.");
});

test("the button stands beside Stop and has nothing to do with it", () => {
  const ask = component("AskButton");
  assert.match(ask, /Ask the engine what became of it/);
  assert.match(PAGE, /`\/api\/pentest\/scans\/\$\{scanId\}\/reconcile\/`/);
  assert.doesNotMatch(ask, /stop\/`|setStop|StopButton/);
  // Stop is drawn first, on its own condition alone.
  const actions = component("ScanActions");
  assert.ok(actions.indexOf("<StopButton") > 0 && actions.indexOf("<StopButton") < actions.indexOf("<AskButton"));
  assert.match(actions, /\{mayBeRunning\(scan\) && <StopButton [^>]*=> onSaid\([^)]*\)\} \/>\}/);
});
