import { useEffect, useState } from "react";
import axios from "axios";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { API } from "@/lib/api";
import { formatScannerName } from "@/lib/format";

const SIGN_IN = { authenticated: "Signed in", unauthenticated: "Not signed in", unverified: "Sign-in not confirmed" };

/** The checks in the coverage ledger that had something to say about their own run. */
export function notesFrom(ledger) {
  const runs = [...(ledger?.scanners_executed ?? []), ...(ledger?.scanners_failed_or_skipped ?? [])];
  return runs.filter((run) => run?.auth_state || run?.reason || run?.warnings?.length);
}

export function RunNotesCard({ runs }) {
  if (!runs.length) return null;
  return (
    <Card data-testid="run-notes">
      <CardHeader>
        <CardTitle>How the checks ran</CardTitle>
        <CardDescription>Read this before the findings: it says what each check could not do.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {runs.map((run) => (
          <div key={run.name} className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{formatScannerName(run.name)}</span>
              {run.auth_state && <Badge variant="outline">{SIGN_IN[run.auth_state] ?? run.auth_state}</Badge>}
            </div>
            {run.reason && <p className="text-sm">{run.reason}</p>}
            {run.warnings?.length > 0 && (
              <ul className="list-disc pl-5 text-sm text-muted-foreground">
                {run.warnings.map((warning, index) => (
                  <li key={`${index}-${warning}`}>{warning}</li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

export default function RunNotes({ scanId }) {
  const [runs, setRuns] = useState([]);
  useEffect(() => {
    if (!scanId) return undefined;
    let live = true;
    axios
      .get(`${API}/scans/detail/${scanId}/coverage`)
      .then(({ data }) => live && setRuns(notesFrom(data)))
      .catch((error) => {
        console.error("Failed to load how the checks ran", error);
        if (live) setRuns([]);
      });
    return () => {
      live = false;
    };
  }, [scanId]);
  return <RunNotesCard runs={runs} />;
}
