import { CircleHelp, FileCode, SearchX } from "lucide-react";

// What the server found out about whether the scanned code uses a vulnerable
// package. The browser only words it: unknown values are printed as received.
const STATES = {
  reachable: { icon: FileCode, label: "Used by your code" },
  not_found: { icon: SearchX, label: "No import found" },
  unknown: { icon: CircleHelp, label: "Use not known" },
};

export default function DependencyUse({ vuln }) {
  const answer = vuln.reachability;
  if (!answer?.status) {
    return vuln.reachable ? (
      <div className="font-medium" data-testid="dependency-use">
        Your code calls the vulnerable function
      </div>
    ) : null;
  }
  const state = STATES[answer.status];
  const Icon = state?.icon ?? CircleHelp;
  const calls = answer.basis === "symbol";
  const evidence = answer.evidence;
  return (
    <div className="col-span-2 space-y-1" data-testid="dependency-use">
      <div className="flex items-center gap-2 font-medium">
        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
        <span>{calls ? "Your code calls the vulnerable function" : (state?.label ?? String(answer.status))}</span>
      </div>
      {answer.reason && <p className="text-muted-foreground">{String(answer.reason)}</p>}
      {evidence?.file && (
        <p className="font-mono text-xs break-all">
          {String(evidence.file)}:{String(evidence.line)}
          {evidence.text ? <span className="ml-2 text-muted-foreground">{String(evidence.text)}</span> : null}
        </p>
      )}
      {answer.status === "not_found" && (
        <p className="text-muted-foreground">The finding still counts: its severity and the release gate are unchanged.</p>
      )}
    </div>
  );
}
