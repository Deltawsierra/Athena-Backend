// Every button and link of the console does something when it is pressed. Run: npm test
// (node --test; Node 22.6 or later runs TypeScript directly).
//
// "Download PDF" on a scan's report, "Build New Pack" and the downloads beside the packs
// did nothing. Each source is read here, so a new control with no handler and no address
// cannot be added unseen.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { routeSaid } from "./route-said.ts";

const SOURCE = fileURLToPath(new URL("..", import.meta.url));

/** Every .tsx of the site. components/ui holds the primitives the controls are made of. */
function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return relative(SOURCE, path) === join("components", "ui") ? [] : sources(path);
    return name.endsWith(".tsx") ? [path] : [];
  });
}

/** The opening tag at `start`, to the `>` that is in no brace and no quote. */
function openingTag(source: string, start: number): string {
  let depth = 0;
  let quote = "";
  for (let i = start; i < source.length; i++) {
    const char = source[i];
    if (quote) {
      if (char === quote && source[i - 1] !== "\\") quote = "";
    } else if (char === '"' || char === "'" || char === "`") quote = char;
    else if (char === "{") depth++;
    else if (char === "}") depth--;
    else if (char === ">" && depth === 0) return source.slice(start, i + 1);
  }
  throw new Error(`an unclosed tag: ${source.slice(start, start + 80)}`);
}

/** The controls in `source` that do nothing when pressed. */
function dead(source: string): string[] {
  const found: string[] = [];
  for (const match of Array.from(source.matchAll(/<(Button|button|a|Link)(?=[\s>])/g))) {
    const tag = openingTag(source, match.index);
    const handled = /\bonClick=\{(?!\s*(?:undefined|null|\(\w*\)\s*=>\s*(?:\{\s*\}|undefined|null))\s*\})/.test(tag);
    const addressed = /\bhref=(?:\{(?!\s*(?:undefined|null|["'`]#?["'`])\s*\})|"(?!#?"))/.test(tag);
    // A form's own button submits it, where the form says what that does.
    const form = source.slice(0, match.index).lastIndexOf("<form");
    const submits =
      /\btype="submit"/.test(tag) &&
      form > source.slice(0, match.index).lastIndexOf("</form") &&
      /\bonSubmit=\{/.test(openingTag(source, form));
    // The trigger around it gives it its handler: <PopoverTrigger asChild><Button ...>
    const triggers = /<\w+Trigger\b[^<]*\basChild>\s*$/.test(source.slice(0, match.index));
    if (!handled && !addressed && !submits && !triggers) found.push(tag.replace(/\s+/g, " "));
  }
  return found;
}

test("the reading of a control tells one that does nothing from one that does", () => {
  const nothing = [
    '<Button size="sm" data-testid="x">Build</Button>', "<button>Go</button>", '<a href="#">Go</a>', '<a href="">Go</a>',
    "<Button onClick={() => {}}>Go</Button>", "<Button onClick={undefined}>Go</Button>", "<Link>Go</Link>",
    '<Button type="submit">Go</Button>', '<form><Button type="submit">Go</Button></form>',
    '<div onClick={() => go()}><Button title="a > b">Go</Button></div>',
  ];
  for (const source of nothing) assert.equal(dead(source).length, 1, source);
  const something = [
    "<Button disabled={a > b} onClick={() => go()}>Go</Button>", "<Button onClick={go}>Go</Button>",
    '<a href="/pentest">Go</a>', "<Link href={HOME}>Go</Link>",
    '<form onSubmit={send}><Button type="submit">Go</Button></form>',
    '<PopoverTrigger asChild>\n  <Button size="icon">Go</Button></PopoverTrigger>',
  ];
  for (const source of something) assert.deepEqual(dead(source), [], source);
});

test("every button and link of the site has a handler or an address", () => {
  const files = sources(SOURCE);
  const controls = files.reduce((all, path) => all + (readFileSync(path, "utf8").match(/<(Button|button|a|Link)(?=[\s>])/g) ?? []).length, 0);
  assert.ok(files.length >= 12 && controls >= 15, `read ${controls} controls in ${files.length} files: the scan is reading the wrong place`);
  const found = files.flatMap((path) => dead(readFileSync(path, "utf8")).map((tag) => `${relative(SOURCE, path)}: ${tag}`));
  assert.deepEqual(found, []);
});

test("a report the backend refuses to serve is refused in its own words", () => {
  const refusal = readFileSync(new URL("../../../tests/fixtures/console/scan-pdf-409.json", import.meta.url), "utf8");
  assert.equal(
    routeSaid(409, refusal),
    "This scan is failed, so there is no report to render. Failed on the engine (OperationalError). The engine's own log says why.",
  );
  assert.equal(routeSaid(404, '{"error":"Scan not found"}'), "Scan not found");
  assert.equal(routeSaid(403, '{"detail":"You do not have permission to perform this action."}'), "You do not have permission to perform this action.");
  // A page from something in between is not the route's words.
  assert.equal(routeSaid(502, "<html>bad gateway</html>"), "The backend answered 502 and gave no reason.");
  const page = readFileSync(new URL("../pages/pentest.tsx", import.meta.url), "utf8");
  assert.match(page, /`\/api\/pentest\/scans\/\$\{scanId\}\/pdf\/`/);
});
