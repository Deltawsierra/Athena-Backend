import { AlertTriangle } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { notServed, type PageData } from "@/lib/page-data";

/** Says that the page's data was not served, and that what is below it was not measured. */
export function NotServed({ answer }: { answer: PageData | undefined }) {
  const said = notServed(answer);
  if (said === null) return null;
  return (
    <Alert className="mb-4" data-testid="alert-not-served">
      <AlertTriangle className="h-4 w-4" />
      <AlertDescription>{said}</AlertDescription>
    </Alert>
  );
}
