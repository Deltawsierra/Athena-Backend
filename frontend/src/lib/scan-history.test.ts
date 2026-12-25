// Every scan the backend lists is in the History. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// The page sends a person to the History before they start a scan again, so a scan
// missing from it is a scan started twice. It read a shape the route never answered. The
// answers read here are the route's own: tests/fixtures/console/, which
// tests/test_the_console_reads_what_the_routes_answer.py holds to what it serves.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { historyOf, scansPage } from "./scan-history.ts";
import { engagementsFrom } from "./scan-request.ts";

const sample = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../../tests/fixtures/console/${name}.json`, import.meta.url), "utf8"));
const FIRST = sample("scans-page-1");
const SECOND = sample("scans-page-2");
const id = (n: number) => `00000000-0000-0000-0000-00000000000${n}`;

test("every scan the route lists is in the history, newest first, as the route gives it", () => {
  const one = scansPage(FIRST, 1);
  const two = scansPage(SECOND, 2);
  assert.deepEqual([one.total, one.nextPage, two.nextPage], [5, 2, null]);

  const listed = historyOf([...one.scans, ...two.scans], []);
  assert.deepEqual(listed.map((entry) => entry.id), [id(5), id(4), id(3), id(2), id(1)]);
  assert.ok(listed.every((entry) => entry.unreadable === null));
  assert.deepEqual(listed.map((entry) => entry.status), ["pending", "unknown", "stopped", "failed", "completed"]);
  for (const [entry, row] of listed.map((entry, i) => [entry, [...FIRST.results, ...SECOND.results][i]] as const)) {
    assert.equal(entry.target, row.target_url);
    assert.equal(entry.when, row.created_at);
    assert.equal(entry.verdictLabel, row.verdict_label);
    assert.equal(entry.scan?.said, row.error_message);
    assert.equal(entry.scan?.runId, row.engine_run_id);
    assert.equal(entry.scan?.stop, row.stop?.state ?? null);
    // The list gives no findings: a count is not made up for it.
    assert.equal(entry.findings, null);
  }
});

test("a scan with no verdict is given none", () => {
  const listed = historyOf(scansPage(FIRST, 1).scans, []);
  assert.deepEqual(listed.map((entry) => [entry.verdict, entry.verdictLabel]), [[null, null], [null, null], [null, null]]);
});

test("a row that cannot be read is shown as one, first, and never dropped", () => {
  const { uuid: _uuid, ...unnamed } = FIRST.results[1];
  const rows = [
    FIRST.results[0], unnamed, null, "text",
    { ...FIRST.results[2], target_url: undefined },
    { ...SECOND.results[0], created_at: "yesterday" },
  ];
  const { scans } = scansPage({ ...FIRST, results: rows }, 1);
  const listed = historyOf(scans, []);
  assert.equal(listed.length, rows.length);
  assert.equal(new Set(listed.map((entry) => entry.key)).size, rows.length, "two rows share a key");
  const unread = listed.slice(0, 5);
  assert.ok(unread.every((entry) => entry.unreadable), "an unreadable row reads as a scan");
  assert.match(unread[0].unreadable ?? "", /uuid/);
  assert.match(unread[3].unreadable ?? "", /target_url/);
  assert.match(unread[4].unreadable ?? "", /created_at/);
  // What it does say is still said.
  assert.equal(unread[3].id, id(3));
  assert.equal(listed[5].id, id(5));
});

test("an answer that is not a list of scans is an error, never an empty history", () => {
  for (const odd of [null, [], FIRST.results, {}, { results: "x" }, { count: 3 }, "text"]) {
    assert.throws(() => scansPage(odd, 1), /scans list/, JSON.stringify(odd));
  }
  // More scans than were counted, or a count that is none, is still a list of them.
  assert.equal(scansPage({ ...FIRST, count: undefined }, 1).total, null);
});

test("a report kept on this device joins its scan, and the backend's state stands", () => {
  const { scans } = scansPage(FIRST, 1);
  const kept = [
    { id: id(3), target: "https://app.customer.example/login", date: "2026-01-05T12:30:00Z", status: "Scan complete", findings: [{}, {}] },
    { id: "an-older-scan", target: "https://old.customer.example/", date: "2025-12-01T00:00:00Z", status: "Scan complete", findings: [] },
  ];
  // A scan listed twice, as when a new one moves the pages, is one entry.
  const listed = historyOf([...scans, scans[2]], kept);
  assert.deepEqual(listed.map((entry) => entry.id), [id(5), id(4), id(3), "an-older-scan"]);
  assert.deepEqual([listed[2].status, listed[2].findings, listed[2].hasReport], ["stopped", 2, true]);
  assert.deepEqual([listed[3].scan, listed[3].findings, listed[3].hasReport, listed[3].verdict], [null, 0, true, null]);
});

test("the page lists what was read, offers the older pages, and says when it could not read", () => {
  const page = readFileSync(new URL("../pages/pentest.tsx", import.meta.url), "utf8");
  assert.ok(page.includes("scansPage("), "the page reads the scans list without scansPage");
  assert.ok(page.includes("historyOf("), "the page builds its history without historyOf");
  assert.ok(page.includes("fetchNextPage"), "the page never reads a second page");
  assert.ok(page.includes('data-testid="text-history-unread"'), "the page cannot say the list was not read");
  assert.ok(!page.includes("verdictFromSeverity"), "the page makes up a verdict the backend did not give");
});

test("the engagements the route answers are the ones a scan can be launched under", () => {
  assert.deepEqual(engagementsFrom(sample("engagements")), [
    { id: 42, label: "Test 42 (running)" },
    { id: 43, label: "Test 43 (planned)" },
  ]);
});
