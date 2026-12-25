import { useState } from "react";
import PageState, { EmptyState } from "@/components/states/PageState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import useResource from "@/lib/useResource";
import ReviewRow from "./ReviewRow";

const STEP = 100;
const MAX = 500;

/** Dismissals waiting for a second person, oldest first. */
export default function Reviews() {
  const [limit, setLimit] = useState(STEP);
  const resource = useResource(`${API}/findings/pending-dismissals?limit=${limit}`);
  const off = resource.data?.meta?.mode === "off";

  return (
    <div className="space-y-6" data-testid="reviews-page">
      <div>
        <h1 className="text-3xl font-bold tracking-tight" data-testid="reviews-title">Dismissals waiting for review</h1>
        <p className="mt-2 text-muted-foreground">
          Each finding below still counts in the release gate until a second person approves its dismissal.
        </p>
      </div>
      {off && (
        <Alert data-testid="reviews-off">
          <AlertDescription>Second-person review is switched off on this server. Dismissals take effect at once.</AlertDescription>
        </Alert>
      )}
      <PageState
        resource={resource}
        what="The review queue"
        notClean="This does not mean that nothing is waiting."
        isEmpty={(data) => (data?.data ?? []).length === 0}
        empty={<EmptyState title="No dismissal is waiting for review">Requests appear here when someone dismisses a finding that needs a second person.</EmptyState>}
      >
        {(data) => {
          const rows = data.data ?? [];
          const total = data.meta?.total;
          return (
            <>
              <p className="text-sm text-muted-foreground" role="status" data-testid="reviews-count">
                Showing {rows.length} of {typeof total === "number" ? total : "an unknown number of"} requests, oldest first.
              </p>
              <ul className="space-y-2">
                {rows.map((finding) => <ReviewRow key={finding.dismissal?.id ?? finding.id} finding={finding} onDecided={resource.reload} />)}
              </ul>
              {typeof total === "number" && rows.length < total && limit < MAX && (
                <Button type="button" variant="outline" size="sm" onClick={() => setLimit((n) => Math.min(n + STEP, MAX))}>Show more</Button>
              )}
              {typeof total === "number" && rows.length < total && limit >= MAX && (
                <p className="text-sm text-muted-foreground">Only the oldest {MAX} are listed. Decide some to see the rest.</p>
              )}
            </>
          );
        }}
      </PageState>
    </div>
  );
}
