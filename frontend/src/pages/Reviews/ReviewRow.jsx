import { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import FindingDecision from "@/components/FindingDecision";
import { Badge } from "@/components/ui/badge";

const when = (value) => {
  const date = value ? new Date(value) : null;
  return date && !Number.isNaN(date.getTime()) ? date.toLocaleString() : "time not recorded";
};

const ASKED = { false_positive: "not an issue", resolved: "resolved", accepted_risk: "an accepted risk" };

const where = (finding) => {
  if (finding.package) return `${finding.package} ${finding.installed_version ?? ""}`.trim();
  if (!finding.file_path) return "Location not recorded";
  return finding.line_start ? `${finding.file_path}:${finding.line_start}` : finding.file_path;
};

/** One dismissal request. Text from the finding is scanned content: rendered as text only. */
export default function ReviewRow({ finding, onDecided }) {
  const [open, setOpen] = useState(false);
  const request = finding.dismissal ?? {};
  const panelId = `review-${finding.id}`;
  return (
    <li className="rounded border p-3 text-sm" data-testid={`review-row-${finding.id}`}>
      <button type="button" className="flex min-h-8 w-full items-start gap-2 text-left" aria-expanded={open} aria-controls={panelId} onClick={() => setOpen((v) => !v)}>
        {open ? <ChevronDown className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" /> : <ChevronRight className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />}
        <span className="space-y-1">
          <span className="flex flex-wrap items-center gap-2">
            <Badge variant="outline">{finding.severity ?? "severity not recorded"}</Badge>
            <span className="font-medium">{finding.title ?? "Untitled finding"}</span>
          </span>
          <span className="block font-mono text-xs text-muted-foreground">{where(finding)}</span>
          <span className="block text-muted-foreground">
            Asked {when(request.requested_at)} to mark it as {ASKED[request.status] ?? request.status ?? "dismissed"}
          </span>
        </span>
      </button>
      {open && (
        <div id={panelId} className="mt-3 space-y-3 pl-6">
          {finding.description && <p>{finding.description}</p>}
          {finding.code_snippet && <pre className="max-h-48 overflow-auto rounded bg-muted p-2 text-xs">{finding.code_snippet}</pre>}
          <FindingDecision finding={finding} onDecided={onDecided} />
        </div>
      )}
    </li>
  );
}
