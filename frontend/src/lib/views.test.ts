// The console's views: what the menu offers, where an old link lands. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// The Dashboard, Attack Paths and Investigations views read routes this backend never had,
// so what they drew was never measured. They are retired. Their one working part, the log
// analysis, has a page of its own.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

import { HOME, RETIRED } from "./views.ts";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const APP = read("../App.tsx");
const HEADER = read("../components/dashboard-header.tsx");
const routes = Array.from(APP.matchAll(/<Route path="([^"]+)"/g), (match) => match[1]);
const menu = Array.from(HEADER.matchAll(/href: "([^"]+)"/g), (match) => match[1]);

test("a retired view has no menu entry and no page, and its old link says it was retired", () => {
  assert.deepEqual(Object.keys(RETIRED).sort(), ["/", "/attack-paths", "/investigations"]);
  for (const [path, view] of Object.entries(RETIRED)) {
    assert.ok(!menu.includes(path), `the menu still offers ${path}`);
    assert.ok(!routes.includes(path), `${path} still has a page of its own`);
    assert.ok(view.name && /never|no /.test(view.why), `${path} does not say why it was retired`);
    assert.ok(routes.includes(view.instead.href), `${path} points at ${view.instead.href}, which is no page`);
    assert.ok(!(view.instead.href in RETIRED), `${path} points at a retired view`);
  }
  assert.match(APP, /Object\.keys\(RETIRED\)/, "the router does not send the old links to the retired page");
  for (const page of ["dashboard", "attack-paths", "investigations"]) {
    assert.ok(!existsSync(new URL(`../pages/${page}.tsx`, import.meta.url)), `${page}.tsx is still there`);
  }
  const page = read("../pages/retired.tsx");
  assert.match(page, /was retired/);
});

test("the menu offers only pages there are, and signing in lands on one of them", () => {
  assert.ok(menu.length > 0, "read no menu entry: the scan is reading the wrong place");
  for (const href of menu) assert.ok(routes.includes(href), `the menu offers ${href}, which is no page`);
  assert.ok(routes.includes(HOME) && !(HOME in RETIRED), `${HOME} is where a sign-in lands`);
  assert.doesNotMatch(read("../pages/login.tsx"), /setLocation\("\/"\)/, "a sign-in lands on a retired view");
  assert.doesNotMatch(HEADER, /href="\/"/, "the header links to a retired view");
});

test("the log analysis is kept, on a page of its own", () => {
  assert.ok(menu.includes("/log-analysis") && routes.includes("/log-analysis"));
  const page = read("../pages/log-analysis.tsx");
  assert.ok(page.includes('"/api/detection/defender/text/"') && page.includes('"/api/detection/defender/file/"'));
});
