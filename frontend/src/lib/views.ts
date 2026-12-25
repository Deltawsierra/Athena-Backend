// Where signing in lands, and the views that were retired. A retired view's old link
// lands on pages/retired.tsx, which says so, and its address answers 410
// (frontend/retired-addresses.ts). views.test.ts holds the menu and the router to this list.

export const HOME = "/pentest";

export interface RetiredView {
  name: string;
  why: string;
  instead: { href: string; label: string };
}

export const RETIRED: Record<string, RetiredView> = {
  "/": {
    name: "Dashboard",
    why: "The service never had a route for its figures, so what it showed was never measured.",
    instead: { href: "/pentest", label: "Penetration Testing" },
  },
  "/attack-paths": {
    name: "Attack Paths",
    why: "The service never had a route for its paths, so what it showed was never found by a test.",
    instead: { href: "/pentest", label: "Penetration Testing" },
  },
  "/investigations": {
    name: "Investigations",
    why: "The service never had a route for its cases. Its log analysis works, and has a page of its own.",
    instead: { href: "/log-analysis", label: "Log Analysis" },
  },
  "/mission-view": {
    name: "Mission View",
    why: "Its figures were examples written into the page, and were never measured.",
    instead: { href: "/pentest", label: "Penetration Testing" },
  },
  "/gnss-drone": {
    name: "GNSS & Drone",
    why: "Its receivers, drones and threats were examples written into the page, and it never watched any.",
    instead: { href: "/pentest", label: "Penetration Testing" },
  },
  "/compliance": {
    name: "Compliance",
    why: "Its figures were examples written into the page, and its forms were lists that it never filled in, saved or sent.",
    instead: { href: "/pentest", label: "Penetration Testing" },
  },
};
