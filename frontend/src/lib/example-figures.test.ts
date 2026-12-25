// A figure that is an example says so where it stands. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// Mission View, GNSS & Drone and Compliance draw figures written into their own source: no
// route serves one. Each carries a plain label, and each page says at its top that nothing
// on it comes from a customer's system. An incident form is never filled in for anybody.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const LABEL = /<ExampleLabel\b/;
/** Per page: the example data it draws, and the names that head it, which are no figures. */
const PAGES = {
  "mission-view": {
    figures: ["riskMatrix", "missionStats", "attackDebtTrend", "roiMetrics", "financialImpact"],
    headings: ["missions", "riskCategories"],
  },
  "gnss-drone": {
    figures: ["gnssThreats", "gnssAssets", "droneInventory", "droneAttackSurface"],
    headings: [],
  },
  compliance: {
    figures: ["controls", "evidencePacks", "evidenceItems", "complianceStats"],
    headings: ["frameworks", "regulatoryForms"],
  },
};

/** The text between the bracket at `open` and the one that closes it. */
function inside(source: string, open: number): string {
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "(") depth++;
    if (source[i] === ")" && --depth === 0) return source.slice(open, i);
  }
  throw new Error("an unclosed bracket");
}

test("the label says what it is", () => {
  const component = read("../components/example-figure.tsx");
  assert.match(component, /"Example figure, not measured"/);
  assert.match(component, /Nothing on this page comes from a customer's system/);
});

for (const [name, { figures, headings }] of Object.entries(PAGES)) {
  const page = read(`../pages/${name}.tsx`);

  test(`${name}: every array it holds is known here as a figure or a heading`, () => {
    const held = Array.from(page.matchAll(/^const (\w+)(?:: [^=]+)? = \[/gm), (match) => match[1]);
    assert.deepEqual(held.sort(), [...figures, ...headings].sort());
  });

  test(`${name}: the first line of the page says where its figures come from`, () => {
    const body = page.slice(page.indexOf("export default function"));
    assert.match(body, /return \(\s*<div [^>]*data-testid="page-[^>]*>\s*<ExamplePageNotice \/>/);
  });

  test(`${name}: every example figure carries the label`, () => {
    const parts = page.split(/^(?=(?:export default )?function )/m).slice(1);
    for (const figure of figures) {
      const drawn = parts.filter((part) => part.includes(figure));
      assert.ok(drawn.length > 0, `${figure} is drawn nowhere`);
      for (const part of drawn) {
        assert.match(part, LABEL, `${figure} is drawn in a part with no label`);
        for (const match of Array.from(part.matchAll(new RegExp(`\\{${figure}\\.map\\(`, "g")))) {
          assert.match(inside(part, match.index + match[0].length - 1), LABEL, `one of ${figure} has no label`);
        }
      }
    }
    assert.doesNotMatch(page, />LIVE</, "an example is called live");
  });
}

test("an incident form starts empty, and holds nothing that could fill it", () => {
  const page = read("../pages/compliance.tsx");
  const forms = page.slice(page.indexOf("const regulatoryForms"), page.indexOf("const complianceStats"));
  assert.match(forms, /fields: \[\s*"Incident Date"/);
  assert.doesNotMatch(forms, /value|filled|completeness|status|draft/);
  assert.doesNotMatch(page, /Pre-populated|pre-populated|export-form|edit-form/);
  assert.doesNotMatch(page, /Spoofing Suspected|No evidence of|Unauthorized Access Attempt|\$0 \(contained\)/i);
  assert.match(page, /Empty/);
});
