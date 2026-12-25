import { Link } from "react-router-dom";
import { Badge } from "@/components/ui/badge";

export const TOP_RISK_LIMIT = 20;

function Row({ finding }) {
  const score = typeof finding.risk_score === "number" ? Math.round(finding.risk_score) : "Not recorded";
  return (
    <li className="flex items-start justify-between gap-4 border-b py-3 last:border-b-0" data-testid="top-risk-row">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium break-words">{finding.title || finding.rule_id || "Untitled finding"}</span>
          <Badge variant="outline">{finding.severity || "severity not recorded"}</Badge>
        </div>
        <p className="font-mono text-xs text-muted-foreground break-all">
          {finding.file_path || "No file recorded"}{finding.line_start ? `:${finding.line_start}` : ""}
        </p>
        {finding.scan_id && (
          <Link className="text-sm underline" to={`/scan/${encodeURIComponent(finding.scan_id)}`}>Open the scan that reported it</Link>
        )}
      </div>
      <div className="shrink-0 text-right">
        <div className="text-xl font-semibold tabular-nums">{score}</div>
        <div className="text-xs text-muted-foreground">risk score</div>
      </div>
    </li>
  );
}

/**
 * The highest-risk findings the server holds for this repository, in the server's order.
 * Findings held for review or dismissed are already left out by the server.
 */
export default function TopRisk({ findings }) {
  const rows = Array.isArray(findings) ? findings : [];
  if (rows.length === 0) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="top-risk-empty">
        No findings with a risk score are stored for this repository. This is not a result on its own: check that a scan has completed.
      </p>
    );
  }
  return (
    <div>
      <p className="text-sm text-muted-foreground" data-testid="top-risk-caption">
        Across all scans of this repository, highest risk score first.
        {rows.length >= TOP_RISK_LIMIT ? ` Showing the first ${rows.length}; there may be more.` : ` Showing all ${rows.length}.`}
      </p>
      <ul className="mt-2">
        {rows.map((finding, index) => <Row key={finding.id ?? finding.fingerprint ?? index} finding={finding} />)}
      </ul>
    </div>
  );
}
