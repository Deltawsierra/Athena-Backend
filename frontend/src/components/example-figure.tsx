// For the views whose figures are examples written into their own source: no route of the
// backend serves one. Each figure carries the label, and each page the line at its top.
// lib/example-figures.test.ts holds the pages to both.

export const EXAMPLE_LABEL = "Example figure, not measured";

export function ExampleLabel() {
  return (
    <span className="block text-[10px] font-normal text-muted-foreground" data-testid="label-example">
      {EXAMPLE_LABEL}
    </span>
  );
}

export function ExamplePageNotice() {
  return (
    <p className="mx-4 mt-4 rounded-md border border-border px-3 py-2 text-xs font-medium" data-testid="notice-example-page">
      Nothing on this page comes from a customer's system: every figure is an example, and none is measured.
    </p>
  );
}
