import { useEffect, useState } from "react";
import axios from "axios";
import { HelpCircle } from "lucide-react";
import FindingDecision from "@/components/FindingDecision";
import { EmptyState, ErrorState, LoadingState } from "@/components/states/PageState";
import { Badge } from "@/components/ui/badge";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";

/**
 * Findings held back for review, each with the reason. They are still stored,
 * so a person can confirm or dismiss them here.
 */
export default function ReviewFindingsPanel({ scanId, version = 0, onDecided }) {
  const [state, setState] = useState({ items: null, error: "" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    (async () => {
      try {
        const { data } = await axios.get(`${API}/vulnerabilities/${scanId}/review`, { signal: controller.signal });
        if (!controller.signal.aborted) setState({ items: data ?? [], error: "" });
      } catch (err) {
        if (!controller.signal.aborted) setState((old) => ({ items: old.items, error: getErrorMessage(err) }));
      }
    })();
    return () => controller.abort();
  }, [scanId, version, attempt]);

  const { items, error } = state;
  if (items === null && !error) return <LoadingState label="Loading findings held for review" />;

  return (
    <section className="space-y-4" data-testid="review-findings">
      <p className="text-sm text-muted-foreground">
        <HelpCircle className="mr-1 inline h-4 w-4" aria-hidden="true" />
        Probably not real problems: unused packages, name matches, unverified leads and findings marked as not an
        issue. Not counted in the score. The release gate still counts findings that only the AI review held.
      </p>
      {error && (
        <ErrorState error={error} what="Findings held for review" notClean="This does not mean that nothing is held." stale={items !== null} onRetry={() => setAttempt((n) => n + 1)} />
      )}
      {items !== null && items.length === 0 && (
        <EmptyState title="No findings are held for review">Every finding of this scan is either in the Findings list or under Removed.</EmptyState>
      )}
      {items !== null && items.length > 0 && (
        <>
          <p className="text-sm" role="status" data-testid="review-count">{items.length} held for review</p>
          <ul className="space-y-2">
            {items.map((v) => (
              <li key={v.id} className="rounded border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">{v.severity}</Badge>
                  <Badge variant="outline">{v.detected_by}</Badge>
                  <span className="font-medium">{v.title}</span>
                </div>
                <div className="mt-1 text-muted-foreground">
                  {v.package ? `${v.package} ${v.installed_version || ""}` : `${v.file_path}:${v.line_start}`} · {v.review_reason ?? "No reason recorded"}
                </div>
                <div className="mt-2">
                  <FindingDecision finding={v} onDecided={onDecided} />
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
