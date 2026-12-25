// A scan is launched under the engagement that authorises it. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// The backend refuses a launch that names no engagement (403: `authorise_target`,
// pentest/views.py). The Pentest page never sent one, so every scan it started was
// refused and the page could not say why beforehand.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { engagementsFrom, scanRequest } from "./scan-request.ts";

const FORM = {
  url: "https://app.customer.example/",
  consent: true,
  recipientEmail: "",
  engagementId: "42",
};

test("the request names the engagement the operator chose", () => {
  const built = scanRequest(FORM);
  assert.ok(built.ok);
  assert.deepEqual(built.request, {
    url: "https://app.customer.example/",
    consent: true,
    recipient_email: undefined,
    engagement_id: 42,
  });
});

test("with no engagement chosen nothing is sent, and the page says what is missing", () => {
  for (const engagementId of ["", " ", "x", "0", "1.5", "-3"]) {
    const built = scanRequest({ ...FORM, engagementId });
    assert.equal(built.ok, false, `engagement ${JSON.stringify(engagementId)} was sent`);
    assert.match(built.ok ? "" : built.problem, /engagement/);
  }
  // The checks the page already made still come first.
  const nothing = scanRequest({ ...FORM, url: " ", engagementId: "" });
  assert.match(nothing.ok ? "" : nothing.problem, /target URL/);
  const unconsented = scanRequest({ ...FORM, consent: false });
  assert.match(unconsented.ok ? "" : unconsented.problem, /consent/);
});

test("the engagements offered are the backend's own, each with its status", () => {
  assert.deepEqual(
    engagementsFrom([
      { id: 7, name: "Spring test", status: "running", scope_hosts: ["customer.example"] },
      { id: 8, name: "Autumn test", status: "planned" },
      { id: 9, name: " " },
      // Not an engagement a launch could name: left out, never offered as one.
      { name: "no id", status: "running" },
      null,
      "text",
    ]),
    [
      { id: 7, label: "Spring test (running)" },
      { id: 8, label: "Autumn test (planned)" },
      { id: 9, label: "Engagement 9 (status not given)" },
    ],
  );
  for (const odd of [null, undefined, {}, "x"]) assert.deepEqual(engagementsFrom(odd), []);
});

test("the page reads the engagements and sends what scanRequest built", () => {
  const page = readFileSync(new URL("../pages/pentest.tsx", import.meta.url), "utf8");
  assert.ok(page.includes('"/api/pentest/engagements/"'), "the page never reads the engagements");
  assert.ok(/scanRequest\(\{/.test(page), "the page builds its launch without scanRequest");
});

test("the page shows no control for a setting the engine does not take", () => {
  // A scan type, a page limit and a list of further targets were shown. The backend read
  // none of them and the engine takes none, so a scan ran the same whatever they said.
  const page = readFileSync(new URL("../pages/pentest.tsx", import.meta.url), "utf8");
  for (const gone of ["scan-type-", "input-max-pages", "textarea-ai-targets", "scanType", "maxPages", "aiTargets"]) {
    assert.ok(!page.includes(gone), `the page still has ${gone}`);
  }
  // What the form asks for is what is sent.
  for (const shown of ["input-target-url", "select-engagement", "input-recipient-email", "checkbox-consent"]) {
    assert.ok(page.includes(shown), `the page lost ${shown}`);
  }
});
