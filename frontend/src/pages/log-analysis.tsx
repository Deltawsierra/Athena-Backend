import { useEffect, useState } from "react";
import { AlertTriangle, FileText, Loader, Upload, Zap } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { apiRequest } from "@/lib/queryClient";
import { useAuth } from "@/lib/auth";

export default function LogAnalysis() {
  useEffect(() => { document.title = "Log Analysis | Athena AI"; }, []);

  const { getAccessToken } = useAuth();
  const [logText, setLogText] = useState("");
  const [logFile, setLogFile] = useState<File | null>(null);
  const [logAnalysis, setLogAnalysis] = useState<any>(null);
  const [logLoading, setLogLoading] = useState(false);
  const [logError, setLogError] = useState<string | null>(null);

  const analyzeLogText = async () => {
    if (!logText.trim()) return;
    setLogLoading(true);
    setLogError(null);
    try {
      const res = await apiRequest("POST", "/api/detection/defender/text/", { content: logText });
      const data = await res.json();
      setLogAnalysis(data);
    } catch (err: any) {
      setLogError(err.message || "Failed to analyze log text");
    } finally {
      setLogLoading(false);
    }
  };

  const analyzeLogFile = async () => {
    if (!logFile) return;
    setLogLoading(true);
    setLogError(null);
    try {
      const formData = new FormData();
      formData.append("uploaded_file", logFile);
      const headers: Record<string, string> = {};
      const token = getAccessToken();
      if (token) {
        headers["Authorization"] = `Bearer ${token}`;
      }
      const res = await fetch("/api/detection/defender/file/", {
        method: "POST",
        headers,
        body: formData,
        credentials: "include",
      });
      if (!res.ok) {
        const text = (await res.text()) || res.statusText;
        throw new Error(`${res.status}: ${text}`);
      }
      const data = await res.json();
      setLogAnalysis(data);
    } catch (err: any) {
      setLogError(err.message || "Failed to analyze log file");
    } finally {
      setLogLoading(false);
    }
  };

  return (
    <div className="pb-8" data-testid="page-log-analysis">
      <div className="px-4 pt-4 mb-4">
        <h1 className="text-xl font-bold tracking-tight dark:neon-text" data-testid="text-page-title">
          Log Analysis
        </h1>
        <p className="text-xs text-muted-foreground mt-1">
          Paste log text or upload a log file, and read what the engine finds in it.
        </p>
      </div>

      <div className="px-4">
        <Card className="glass-card glow-border overflow-visible">
          <CardHeader>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <FileText className="h-4 w-4 text-muted-foreground" />
              Log Analysis
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div>
              <label className="text-xs font-medium text-muted-foreground mb-1.5 block">Paste Log Data</label>
              <Textarea value={logText} onChange={(e) => setLogText(e.target.value)} rows={6} placeholder="Paste raw log text for analysis..." data-testid="textarea-log-input" />
            </div>
            <Button onClick={analyzeLogText} disabled={logLoading || !logText.trim()} data-testid="button-analyze-log">
              {logLoading ? <Loader className="h-4 w-4 animate-spin" /> : <Zap className="h-4 w-4" />}
              {logLoading ? "Analyzing..." : "Analyze Log"}
            </Button>
            <div className="border-t pt-4">
              <label className="text-xs font-medium text-muted-foreground mb-1.5 block">Or Upload Log File</label>
              <input type="file" onChange={(e) => setLogFile(e.target.files?.[0] || null)} className="text-xs text-muted-foreground" data-testid="input-log-file" />
              <Button variant="outline" className="mt-2" onClick={analyzeLogFile} disabled={logLoading || !logFile} data-testid="button-upload-log">
                <Upload className="h-4 w-4" />
                Upload &amp; Analyze
              </Button>
            </div>
            {logError && (
              <div className="rounded-md p-3 text-xs text-red-400 border border-red-500/20" style={{ background: "rgba(255, 71, 87, 0.05)" }} data-testid="text-log-error">
                <AlertTriangle className="h-3.5 w-3.5 inline mr-1.5" />
                {logError}
              </div>
            )}
            {logAnalysis && (
              <Card className="glass-card overflow-visible mt-4">
                <CardHeader><CardTitle className="text-sm">Analysis Results</CardTitle></CardHeader>
                <CardContent>
                  <pre className="text-xs whitespace-pre-wrap font-mono text-muted-foreground" data-testid="text-log-results">{JSON.stringify(logAnalysis, null, 2)}</pre>
                </CardContent>
              </Card>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
