// The address of a retired view answers 410, and says in one sentence what became of it.
// The site routes its own addresses in the browser, where no status can be said, so the
// servers this repository starts (npm run dev, npm run preview) answer these themselves. A
// host that serves the built files does the same: README, "Running it". Inside the site an
// old link lands on src/pages/retired.tsx.
import type { IncomingMessage, ServerResponse } from "node:http";

import { RETIRED } from "./src/lib/views.ts";

const escaped = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");

/** The answer to `address`, or null when it is no retired view's. "/" is where the site is
 * loaded from, so it is never answered here. */
export function answerRetired(address: string): { status: 410; body: string } | null {
  const path = address.split(/[?#]/, 1)[0].replace(/(.)\/+$/, "$1");
  if (path === "/" || !Object.hasOwn(RETIRED, path)) return null;
  const view = RETIRED[path];
  return {
    status: 410,
    body: `<!doctype html><html lang="en"><meta charset="utf-8"><title>View retired | Athena AI</title>
<p>The ${escaped(view.name)} view was retired, and <a href="${escaped(view.instead.href)}">${escaped(view.instead.label)}</a> is the page to use instead.</p></html>`,
  };
}

interface Server {
  middlewares: { use(handle: (request: IncomingMessage, response: ServerResponse, next: () => void) => void): unknown };
}

/** The plugin of vite.config.ts that gives that answer. */
export function retiredAddresses() {
  const answer = (server: Server) => {
    server.middlewares.use((request, response, next) => {
      const said = answerRetired(request.url ?? "");
      if (said === null) return next();
      response.statusCode = said.status;
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.end(said.body);
    });
  };
  return { name: "retired-addresses", configureServer: answer, configurePreviewServer: answer };
}
