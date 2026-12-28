import { useState } from "react";
import { API } from "@/lib/api";
import { ErrorState, LoadingState } from "@/components/states/PageState";
import useResource from "@/lib/useResource";
import { KINDS, kindLabel, leadOutcome } from "./policyText";

const basisLine = (data) =>
  data.basis === "declared"
    ? `Judged against version ${data.policy_number ?? "?"} of the declaration.`
    : "No declaration was applied: these verdicts are inferred from the responses alone.";

function Leads({ leads }) {
  if (!leads) return null;
  return (
    <section className="space-y-2" data-testid="route-leads">
      <h4 className="text-sm font-medium">Routes without a guard in the code ({leads.total ?? "not recorded"})</h4>
      <p className="text-xs text-muted-foreground">A missing guard is a reason to test, not a finding. &quot;Could not be tested&quot; does not mean refused.</p>
      {(leads.items ?? []).length === 0 ? (
        <p className="text-sm text-muted-foreground">The code scan found no route without a guard.</p>
      ) : (
        <ul className="space-y-1 text-sm">
          {leads.items.map((lead) => (
            <li key={`${lead.method} ${lead.template}`} className="flex flex-wrap gap-x-3">
              <span className="font-mono">{lead.method} {lead.template}</span>
              <span>{leadOutcome(lead.outcome)}</span>
              {lead.file && <span className="text-muted-foreground">{lead.file}{lead.line ? `:${lead.line}` : ""}</span>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** What one live test saw, set against the declaration. A zero is always shown beside what was not decided. */
export default function ExpectedResults({ repoId, scanId }) {
  const [kind, setKind] = useState("unexpected_access");
  const base = `${API}/repositories/${repoId}/access-policy/results?scan_id=${encodeURIComponent(scanId)}`;
  const { data, error, loading, reload, stale } = useResource(`${base}&kind=${kind}`);
  if (loading && !data) return <LoadingState label="Loading what the test saw" rows={2} />;
  if (!data) return <ErrorState what="The results of this test" error={error} notClean="This does not mean nothing unexpected was found." onRetry={reload} />;
  const counts = data.counts ?? {};
  return (
    <div className="space-y-4" data-testid="expected-results">
      {error && <ErrorState what="The results of this test" error={error} stale={stale} onRetry={reload} />}
      <p className="text-sm" data-testid="results-basis">{basisLine(data)}</p>
      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Kind of result">
        {KINDS.map((entry) => (
          <button key={entry.id} type="button" role="tab" aria-selected={kind === entry.id} onClick={() => setKind(entry.id)}
            className={`rounded-md border px-3 py-1.5 text-sm ${kind === entry.id ? "bg-secondary font-medium" : ""}`} data-testid={`kind-${entry.id}`}>
            {entry.label} <span className="tabular-nums">{counts[entry.id] ?? 0}</span>
          </button>
        ))}
      </div>
      <p className="text-xs text-muted-foreground">{KINDS.find((entry) => entry.id === kind)?.help}</p>
      {data.items.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="no-rows">Nothing under &quot;{kindLabel(kind)}&quot; in this test.</p>
      ) : (
        <ul className="space-y-1 text-sm" data-testid="result-rows">
          {data.items.map((row, index) => (
            <li key={index} className="flex flex-wrap gap-x-3">
              <span className="font-mono">{row.method} {row.path}</span>
              {row.actor && <span>{row.actor}{row.role ? ` (${row.role})` : ""}</span>}
              <span className="text-muted-foreground">{row.why}</span>
              {row.suppressed && <span>Not reported</span>}
            </li>
          ))}
        </ul>
      )}
      {data.total > data.items.length && <p className="text-xs text-muted-foreground">Showing {data.items.length} of {data.total}.</p>}
      {data.tenant_isolation && <p className="text-sm" data-testid="tenant-isolation">Tenants kept apart: {String(data.tenant_isolation).replace(/^not_tested: /, "not tested. ")}</p>}
      {(data.rules_matching_no_route ?? []).length > 0 && (
        <p className="text-sm" data-testid="unmatched-rules">Rules that match no known route: {data.rules_matching_no_route.join(", ")}</p>
      )}
      <Leads leads={data.route_leads} />
    </div>
  );
}
