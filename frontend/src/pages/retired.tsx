import { useEffect } from "react";
import { Link, useLocation } from "wouter";
import { Archive } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RETIRED } from "@/lib/views";
import NotFound from "@/pages/not-found";

export default function Retired() {
  const [location] = useLocation();
  // The router matches an old link with or without its last slash.
  const view = RETIRED[location.replace(/(.)\/+$/, "$1")];
  useEffect(() => { document.title = "View retired | Athena AI"; }, []);

  if (!view) return <NotFound />;
  return (
    <div className="px-4 py-8 flex justify-center" data-testid="page-retired">
      <Card className="w-full max-w-lg">
        <CardHeader>
          <CardTitle className="text-sm font-semibold flex items-center gap-2" data-testid="text-retired-title">
            <Archive className="h-4 w-4 text-muted-foreground" />
            The {view.name} view was retired
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm text-muted-foreground">
          <p data-testid="text-retired-why">{view.why}</p>
          <p>
            Go to{" "}
            <Link href={view.instead.href} className="text-primary underline" data-testid="link-retired-instead">
              {view.instead.label}
            </Link>{" "}
            instead, and update a bookmark that brought you here.
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
