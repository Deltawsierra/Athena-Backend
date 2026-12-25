// No page shows a figure or an event nobody measured. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// The dashboard drew fixed trends ("+28", "+22", "+2%") and fixed sparklines beside its
// figures, and the attack-paths page told a fixed story of customer records reached,
// evidence and all, as if a test had found it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SOURCE = fileURLToPath(new URL("..", import.meta.url));

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name) ? [path] : [];
  });
}

test("no page writes a trend, or a history to draw one from, into its own source", () => {
  for (const path of sources(SOURCE)) {
    const text = readFileSync(path, "utf8");
    assert.doesNotMatch(text, /\bchange="[+-]?\d/, `${path}: a fixed trend`);
    assert.doesNotMatch(text, /sparklineMap/, `${path}: a fixed history`);
  }
});

test("no page tells a compromise nobody found", () => {
  for (const path of sources(SOURCE)) {
    assert.doesNotMatch(readFileSync(path, "utf8"), /customer PII and financial records/, path);
  }
});

test("the header shows no notification nobody recorded", () => {
  // Five events were written into the header, with ages that never changed. No route of the
  // backend serves notifications, so the header says that none are recorded.
  const header = readFileSync(new URL("../components/dashboard-header.tsx", import.meta.url), "utf8");
  assert.match(header, /No notifications are recorded here/);
  for (const invented of [/\bago"/, /unread/i, /Critical CVE/, /notifications\s*=/, /button-mark-all-read/]) {
    assert.doesNotMatch(header, invented);
  }
});
