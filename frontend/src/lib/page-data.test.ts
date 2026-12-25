// A page whose data the backend does not serve says so. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// The Dashboard, Attack Paths and Investigations pages and the news ticker each read a
// route this backend does not have. The 404 was read as "no data": the pages showed zero
// scans and zero threats, and the ticker said monitoring was active, with nothing to tell
// an operator that none of it had been measured.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { headlines, notServed, readPageData } from "./page-data.ts";

const answering = (status: number, body: unknown) => async () => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => {
    if (body instanceof Error) throw body;
    return body;
  },
});

test("a route that is not there is not an empty answer", async () => {
  assert.deepEqual(await readPageData("/api/x", answering(404, {})), { served: false, status: 404 });
  assert.deepEqual(await readPageData("/api/x", answering(500, {})), { served: false, status: 500 });
  const unreadable = await readPageData("/api/x", answering(200, new SyntaxError("not JSON")));
  assert.deepEqual(unreadable, { served: false, status: 200 });
  const lost = await readPageData("/api/x", async () => {
    throw new TypeError("Failed to fetch");
  });
  assert.deepEqual(lost, { served: false, status: null });
  const read = await readPageData("/api/x", answering(200, { stats: { totalScans: 0 } }));
  assert.deepEqual(read, { served: true, data: { stats: { totalScans: 0 } } });
});

test("the page says its figures are not measurements, and why", () => {
  const missing = notServed({ served: false, status: 404 }) ?? "";
  assert.match(missing, /does not serve/);
  assert.match(missing, /not measurements/);
  const refused = notServed({ served: false, status: 403 }) ?? "";
  assert.match(refused, /403/);
  assert.match(refused, /not measurements/);
  assert.doesNotMatch(refused, /does not serve/);
  const lost = notServed({ served: false, status: null }) ?? "";
  assert.match(lost, /did not answer/);
  assert.match(lost, /not measurements/);
  // Read, or still being read: nothing to say.
  assert.equal(notServed({ served: true, data: {} }), null);
  assert.equal(notServed(undefined), null);
});

test("the ticker claims nothing it has not read", () => {
  assert.deepEqual(headlines({ served: true, data: ["One", "", "Two"] }), ["One", "Two"]);
  for (const answer of [undefined, { served: false, status: 404 } as const, { served: true, data: [] } as const]) {
    const said = headlines(answer);
    assert.equal(said.length, 1);
    assert.doesNotMatch(said[0], /active|connecting/i);
  }
  assert.match(headlines({ served: false, status: 404 })[0], /could not be read/);
});

test("each page that reads such a route shows what readPageData found", () => {
  const pages = {
    "../pages/dashboard.tsx": "/api/dashboard/summary",
    "../pages/attack-paths.tsx": "/api/attack-paths/data",
    "../pages/investigations.tsx": "/api/investigations/data",
  };
  for (const [page, route] of Object.entries(pages)) {
    const text = readFileSync(new URL(page, import.meta.url), "utf8");
    assert.ok(text.includes(`readPageData("${route}")`), `${page} reads ${route} another way`);
    assert.ok(/<NotServed answer=\{\w+\} \/>/.test(text), `${page} never says its data was not served`);
  }
  const ticker = readFileSync(new URL("../components/news-ticker.tsx", import.meta.url), "utf8");
  assert.ok(ticker.includes('readPageData("/api/dashboard/news")') && ticker.includes("headlines("), "the ticker");
});
