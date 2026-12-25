import { formatScannerName } from "@/lib/format";
import { describeStatus } from "@/lib/status";
import { Block } from "./parts";

const SIGN_IN = { authenticated: "Signed in", unauthenticated: "Not signed in", unverified: "Sign-in not confirmed" };

/** Every check in the ledger, whatever it reported: a failed check must not vanish for lack of a note. */
export function checksFrom(ledger) {
  return [...(ledger?.scanners_failed_or_skipped ?? []), ...(ledger?.scanners_executed ?? [])].filter((run) => run?.name);
}

/** The engine's own words for why it fell short; `error` is what live stages write. */
export const whyOf = (run) => run.error ?? run.reason ?? "";

export default function Checks({ ledger }) {
  const nothing = ledger?.final ? "No check was recorded for this run." : "No check has reported yet.";
  const runs = checksFrom(ledger);
  return (
    <Block testId="run-checks" title="Checks" description="Each check this run asked for, and how it ended. A check that is not listed was not asked for.">
      {runs.length === 0 && <p className="text-sm text-muted-foreground">{nothing}</p>}
      <ul className="space-y-3">
        {runs.map((run) => {
          const status = describeStatus(run.status);
          const Icon = status.icon;
          const why = whyOf(run);
          return (
            <li key={run.name} className="text-sm" data-testid="run-check">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium">{formatScannerName(run.name)}</span>
                <span className={`inline-flex items-center gap-1 ${status.className}`}><Icon className="h-4 w-4" />{status.label}</span>
                {run.auth_state && <span className="text-muted-foreground">{SIGN_IN[run.auth_state] ?? run.auth_state}</span>}
                {typeof run.findings_count === "number" && <span className="text-muted-foreground tabular-nums">{run.findings_count} reported</span>}
              </div>
              {why && <p>{why}</p>}
              {run.warnings?.length > 0 && (
                <ul className="list-disc pl-5 text-muted-foreground">
                  {run.warnings.map((warning, index) => <li key={`${index}-${warning}`}>{warning}</li>)}
                </ul>
              )}
            </li>
          );
        })}
      </ul>
    </Block>
  );
}
