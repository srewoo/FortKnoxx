import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { AlertTriangle, Shield } from "lucide-react";

const SEVERITIES = [
  { key: "critical_count", label: "Critical", box: "bg-red-500/10 border-red-500/20", text: "text-red-600 dark:text-red-400", testId: "scan-critical" },
  { key: "high_count", label: "High", box: "bg-orange-500/10 border-orange-500/20", text: "text-orange-600 dark:text-orange-400", testId: "scan-high" },
  { key: "medium_count", label: "Medium", box: "bg-yellow-500/10 border-yellow-500/20", text: "text-yellow-700 dark:text-yellow-400", testId: "scan-medium" },
  { key: "low_count", label: "Low", box: "bg-blue-500/10 border-blue-500/20", text: "text-blue-600 dark:text-blue-400", testId: "scan-low" },
];

/** A number the server did not send is "Not recorded", never 0. */
function Count({ className = "", size, testId, value }) {
  const known = typeof value === "number";
  return (
    <div className={known ? `${size} font-bold tabular-nums ${className}` : "text-xs font-medium text-muted-foreground"} data-testid={testId}>
      {known ? value : "Not recorded"}
    </div>
  );
}

export default function SecurityIssuesCard({ scan }) {
  return (
    <Card>
      <CardHeader className="pb-3 border-b border-border">
        <CardTitle className="flex items-center gap-2 text-lg">
          <Shield className="h-5 w-5 text-red-600 dark:text-red-400" />
          Security Vulnerabilities
        </CardTitle>
        <CardDescription>Issues found that may pose security risks</CardDescription>
      </CardHeader>
      <CardContent className="pt-4">
        <div className="flex items-center justify-between mb-4">
          <span className="text-sm text-muted-foreground">Total Issues Found</span>
          <Count size="text-3xl" testId="scan-total-issues" value={scan?.vulnerabilities_count} />
        </div>
        <div className="grid grid-cols-4 gap-2">
          {SEVERITIES.map((s) => (
            <div key={s.key} className={`text-center p-2 rounded-lg border ${s.box}`}>
              <div className={`text-xs font-medium ${s.text}`}>{s.label}</div>
              <Count className={s.text} size="text-xl" testId={s.testId} value={scan?.[s.key]} />
            </div>
          ))}
        </div>
        {(scan?.critical_count > 0 || scan?.high_count > 0) && (
          <div className="mt-3 p-2 bg-red-500/10 border border-red-500/20 rounded text-xs text-red-700 dark:text-red-300 flex items-center gap-1">
            <AlertTriangle className="h-3 w-3" />
            {scan?.critical_count > 0 ? 'Start with the critical issues.' : 'Start with the high-severity issues.'}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
