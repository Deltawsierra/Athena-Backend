// The site says nothing about its own state that nothing checked. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// The sign-in page said "ENCRYPTED CONNECTION ESTABLISHED" whatever the connection was, and
// offered a demo with sample data the pages no longer have. A word such as "live" or
// "protected" written into a page is true only by accident.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const SOURCE = fileURLToPath(new URL("..", import.meta.url));
const read = (path: string) => readFileSync(join(SOURCE, path), "utf8");
const CLAIMS =
  /\b(live|online|offline|monitor(?:s|ed|ing)?|secured?|protect(?:s|ed|ion)|active|encrypted|operational|established|connected|running|real-time|verified|guaranteed|trusted|comprehensive|safe|AI-powered)\b/gi;

/** Every .tsx of the site but the primitives in components/ui. */
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return relative(SOURCE, path) === join("components", "ui") ? [] : sources(path);
    return name.endsWith(".tsx") ? [relative(SOURCE, path)] : [];
  });
}

/** What a page may show: its source without comments, imports and class names, and of what
 * is left, only the text in quotes and between tags. */
function shown(source: string): string[] {
  const kept = source
    .replace(/\{?\/\*[\s\S]*?\*\/\}?/g, "")
    .replace(/^\s*\/\/.*$/gm, "")
    .replace(/^import [\s\S]*?;$/gm, "")
    .replace(/className=(?:"[^"]*"|\{`[^`]*`\}|\{cn\([\s\S]*?\)\})/g, "");
  return [...Array.from(kept.matchAll(/"([^"\n]*)"|`([^`]*)`/g), (m) => m[1] ?? m[2]),
    ...Array.from(kept.matchAll(/>([^<>{}]*[A-Za-z][^<>{}]*)[<{]/g), (m) => m[1])];
}

/** Sentences that use such a word of something checked, or of nothing's state at all. */
const CHECKED = [
  // What the browser reports of the page's own address.
  "over plain HTTP: what you type here is not encrypted",
  // The engagement's own status, which the route gives and the launch needs.
  "set it to running",
  "one that is not running",
  // What a person should do, or may have to: said where the list could not be read.
  "A scan may be running that is not shown",
];

test("no page claims a state of its own that nothing checked", () => {
  const files = sources(SOURCE);
  assert.ok(files.length >= 12, `read ${files.length} files: the scan is reading the wrong place`);
  const found = files.flatMap((path) => {
    const source = read(path);
    // The example pages say at their top that nothing on them is measured, and every
    // figure there carries the label (example-figures.test.ts).
    if (source.includes("<ExamplePageNotice />")) return [];
    return shown(source)
      .filter((words) => words.match(CLAIMS) && !CHECKED.some((sentence) => words.replace(/\s+/g, " ").includes(sentence)))
      .map((words) => `${path}: ${words.replace(/\s+/g, " ").trim()}`);
  });
  assert.deepEqual(found, []);
});

test("the sign-in page says of the connection what the browser reports", () => {
  const page = read("pages/login.tsx");
  assert.match(page, /window\.location\.protocol === "https:"/);
  assert.match(page, /not encrypted/);
});

test("no demo is offered, and an old one signs nobody in", () => {
  for (const path of ["pages/login.tsx", "lib/auth.tsx", "lib/queryClient.ts"]) {
    assert.doesNotMatch(read(path), /demo|sample data/i, path);
  }
});

test("the example pages and the menu that leads to them promise nothing", () => {
  const header = read("components/dashboard-header.tsx");
  for (const href of ["/mission-view", "/gnss-drone", "/compliance"]) {
    assert.match(header, new RegExp(`href: "${href}"[^}]*description: "[^"]*[Ee]xample`), href);
  }
  assert.doesNotMatch(read("pages/gnss-drone.tsx"), /across your fleet|>Active Threats</);
});
