import { Link } from "react-router-dom";
import { AlertTriangle, CircleDashed, Loader2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { scanKind } from "@/lib/scanType";
import { failsOn, gateHeadline, shownTime } from "./gateText";
import useGate from "./useGate";

const SHOWN_BREACHES = 5;

function Frame({ children, compact, testid = "gate-verdict" }) {
  const shape = compact ? "text-sm" : "rounded-lg border p-4";
  return (
    <section aria-label="Release gate" className={`${shape} text-left`} data-testid={testid}>
      {!compact && <h2 className="text-sm font-medium text-muted-foreground mb-2">Release gate</h2>}
      {children}
    </section>
  );
}

function Breaches({ gate }) {
  const breaches = Array.isArray(gate.breaches) ? gate.breaches : [];
  if (breaches.length === 0) return null;
  const total = typeof gate.breach_count === "number" ? gate.breach_count : breaches.length;
  const shown = breaches.slice(0, SHOWN_BREACHES);
  return (
    <div className="mt-3" data-testid="gate-breaches">
      <p className="text-sm font-medium">Findings that fail the gate ({shown.length} of {total})</p>
      <ul className="mt-1 space-y-1 text-sm">
        {shown.map((breach, index) => (
          <li key={breach.id ?? index} className="flex flex-wrap items-center gap-2">
            <Badge variant="outline">{breach.severity || "severity not recorded"}</Badge>
            <span className="break-all">{breach.title || "Untitled finding"}</span>
            {breach.file_path && (
              <span className="font-mono text-xs text-muted-foreground break-all">
                {breach.file_path}{breach.line_start ? `:${breach.line_start}` : ""}
              </span>
            )}
            {breach.kev && <Badge variant="outline">Known exploited</Badge>}
            {breach.dismissal_pending && <Badge variant="outline" data-testid="gate-dismissal-pending">Dismissal waiting for review</Badge>}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Details({ gate, scan }) {
  const reasons = Array.isArray(gate.reasons) ? gate.reasons : [];
  const severities = failsOn(gate);
  return (
    <>
      {reasons.length > 0 && (
        <ul className="mt-2 list-disc pl-5 text-sm" data-testid="gate-reasons">
          {reasons.map((reason) => <li key={reason} className="break-words">{reason}</li>)}
        </ul>
      )}
      <Breaches gate={gate} />
      <p className="mt-3 text-xs text-muted-foreground" data-testid="gate-footer">
        Evaluated {shownTime(gate.evaluated_at)}. {severities ? `Fails on ${severities}.` : "The severities it fails on were not recorded."}
        {scanKind(scan) === "pull_request" && " Only problems new in this pull request count."}
      </p>
    </>
  );
}

/** On the scan page itself the router does not scroll to a #fragment, so do it here. */
function showWhatRan() {
  document.getElementById("what-ran")?.scrollIntoView({ behavior: "smooth" });
}

/** The gate as received. No state here reads as a pass unless the server said so. */
export function GateView({ compact = false, gate, linkToScan = false, newerRunning = false, resource, scan, scanLabel }) {
  const { error, loading, reload } = resource;
  if (!scan) {
    return (
      <Frame compact={compact}>
        <p className="flex items-center gap-2 font-medium">
          {newerRunning ? <Loader2 className="h-4 w-4" /> : <CircleDashed className="h-4 w-4" />}
          {newerRunning ? "Not scanned yet. A scan is running." : "Not scanned"}
        </p>
        {!compact && <p className="mt-1 text-sm text-muted-foreground">{newerRunning ? "No code scan has finished yet, so there is nothing to evaluate. This is not a pass." : "There is no code scan to evaluate yet. This is not a pass."}</p>}
      </Frame>
    );
  }
  if (loading && !gate) {
    return (
      <Frame compact={compact}>
        <div role="status" aria-label="Reading the release gate"><Skeleton className="h-6 w-56" /></div>
      </Frame>
    );
  }
  if (!gate) {
    return (
      <Frame compact={compact}>
        <div role="alert" className="text-sm">
          <p className="flex items-center gap-2 font-medium text-destructive"><AlertTriangle className="h-4 w-4" />The gate could not be read. This is not a pass.</p>
          {error && <p className="mt-1 text-muted-foreground break-words">{error}</p>}
          <Button type="button" variant="outline" size="sm" className="mt-2" onClick={reload} data-testid="gate-retry">Try again</Button>
        </div>
      </Frame>
    );
  }
  const headline = gateHeadline(gate, scan);
  const Icon = headline.icon;
  const kind = scanKind(scan);
  const live = kind === "live" || kind === "agent";
  const scanPath = `/scan/${encodeURIComponent(scan.id)}`;
  return (
    <Frame compact={compact}>
      <p className={`flex flex-wrap items-center gap-2 font-semibold ${compact ? "" : "text-lg"} ${headline.className}`} data-testid="gate-headline" data-outcome={headline.outcome}>
        <Icon className="h-5 w-5 shrink-0" />
        <span>{headline.label}</span>
      </p>
      {scanLabel && <p className="text-sm text-muted-foreground" data-testid="gate-scan-label">{scanLabel}</p>}
      {newerRunning && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
          <Loader2 className="h-4 w-4 shrink-0" /><span data-testid="gate-newer-running">A newer scan is running.</span>
        </p>
      )}
      {error && <p role="alert" className="mt-1 text-sm text-destructive">This could not be refreshed and may be out of date. {error}</p>}
      {headline.outcome === "passed" && typeof gate.exempted_count === "number" && gate.exempted_count > 0 && (
        <p className="mt-1 text-sm" data-testid="gate-exempt">
          {gate.exempted_count} {gate.exempted_count === 1 ? "finding is" : "findings are"} exempt (dismissed, resolved or accepted) and not counted.
        </p>
      )}
      <p className="mt-1 text-sm">
        {live && <Link className="underline" to={`${scanPath}?tab=run`} data-testid="gate-run-link">See which checks ran</Link>}
        {!live && (
          <Link className="underline" to={`${scanPath}#what-ran`} onClick={showWhatRan} data-testid={linkToScan ? "gate-scan-link" : "gate-what-ran-link"}>
            See what ran in this scan
          </Link>
        )}
      </p>
      {!compact && <Details gate={gate} scan={scan} />}
    </Frame>
  );
}

/**
 * The release gate of one scan, read from the server.
 * `scan` null means the repository has no scan to evaluate.
 */
export default function GateVerdict({ compact = false, linkToScan = false, newerRunning = false, scan, scanLabel }) {
  const resource = useGate(scan?.id ?? null);
  return <GateView compact={compact} gate={resource.data} linkToScan={linkToScan} newerRunning={newerRunning} resource={resource} scan={scan} scanLabel={scanLabel} />;
}
