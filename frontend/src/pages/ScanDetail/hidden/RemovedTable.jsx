import { useState } from "react";
import { FileX2 } from "lucide-react";
import { EmptyState, ErrorState, LoadingState } from "@/components/states/PageState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import useRemoved from "./useRemoved";
import { BY_REPOSITORY, describeStage, removedCounts, removedTotal } from "./stages";

const where = (row) => {
  if (row.package) return `${row.package} ${row.installed_version ?? ""}`.trim();
  if (!row.file_path) return "Location not recorded";
  return row.line_start ? `${row.file_path}:${row.line_start}` : row.file_path;
};

function Row({ row }) {
  const stage = describeStage(row.stage);
  return (
    <li className="rounded border p-3 text-sm" data-testid="removed-row">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{row.severity ?? "severity not recorded"}</Badge>
        {row.detected_by && <Badge variant="outline">{row.detected_by}</Badge>}
        <span className="font-medium">{row.title ?? row.rule_id ?? "Untitled finding"}</span>
      </div>
      <p className="mt-1 font-mono text-xs text-muted-foreground">{where(row)}</p>
      <p className="mt-2"><span className="font-medium">{stage.label}:</span> {row.reason ?? "No reason recorded"}</p>
      {stage.byRepository && <p className="mt-1 text-amber-700 dark:text-amber-400" data-testid="removed-by-repository">{BY_REPOSITORY}</p>}
      {row.merged_into && <p className="mt-1 text-xs text-muted-foreground">Kept as finding {row.merged_into}</p>}
      {row.code_snippet && <pre className="mt-2 max-h-40 overflow-auto rounded bg-muted p-2 text-xs">{row.code_snippet}</pre>}
    </li>
  );
}

/**
 * Findings the pipeline removed from the list: a read-only record with the stage and the reason.
 * Everything shown comes from scanned code, so it is rendered as text only.
 */
export default function RemovedTable({ scanId }) {
  const [stage, setStage] = useState("");
  const { state, loadMore, retry } = useRemoved(scanId, stage);
  const { rows, counts, fetched, serverTotal, loading, error } = state;
  if (loading && counts === null) return <LoadingState label="Loading removed findings" />;
  if (error && counts === null) {
    return <ErrorState error={error} what="Removed findings" notClean="This does not mean that nothing was removed." onRetry={retry} />;
  }

  const stages = removedCounts(counts);
  const total = stage ? (counts[stage] ?? 0) : removedTotal(counts);
  const hasMore = fetched < serverTotal && rows.length < total;
  const chip = (value, label, count) => (
    <Button key={value || "all"} type="button" size="sm" variant={stage === value ? "default" : "outline"} aria-pressed={stage === value} onClick={() => setStage(value)} data-testid={`removed-stage-${value || "all"}`}>
      {label} ({count})
    </Button>
  );

  return (
    <div className="space-y-4" data-testid="removed-findings">
      {error && <ErrorState error={error} what="More removed findings" notClean="The list below is incomplete." onRetry={retry} />}
      {stages.length === 0 ? (
        <EmptyState title="No removed findings are recorded for this scan">
          The pipeline did not record removing any finding. Findings held for review are listed separately.
        </EmptyState>
      ) : (
        <>
          <div className="flex flex-wrap gap-2" role="group" aria-label="Stage that removed the finding">
            {chip("", "All stages", removedTotal(counts))}
            {stages.map(([name, count]) => chip(name, describeStage(name).label, count))}
          </div>
          <p className="text-sm text-muted-foreground" role="status" data-testid="removed-count">
            <FileX2 className="mr-1 inline h-4 w-4" aria-hidden="true" />
            Showing {rows.length} of {total} removed findings. They cannot be changed here.
          </p>
          <ul className="space-y-2">
            {rows.map((row, index) => <Row key={`${row.finding_id ?? "row"}-${row.seq ?? index}`} row={row} />)}
          </ul>
          {hasMore && (
            <Button type="button" variant="outline" size="sm" disabled={loading} onClick={loadMore} data-testid="removed-more">
              {loading ? "Loading…" : "Show more"}
            </Button>
          )}
        </>
      )}
    </div>
  );
}
