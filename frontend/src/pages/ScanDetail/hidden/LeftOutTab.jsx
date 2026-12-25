import { useState } from "react";
import ReviewFindingsPanel from "@/components/ReviewFindingsPanel";
import RemovedTable from "./RemovedTable";
import { leftOutSummary } from "./stages";

const VIEWS = [
  { id: "held", label: "Held for review" },
  { id: "removed", label: "Removed" },
];

function Summary({ scan }) {
  const summary = leftOutSummary(scan);
  let text = `${summary.count} findings were held or removed between the scanners and the Findings list.`;
  if (!summary.recorded) {
    text = "Not recorded for this scan. Older scans, live tests and scans that are still running do not record what was left out, so the lists below may be incomplete.";
  } else if (summary.nothing) {
    text = "Nothing was left out: every finding the scanners reported is in the Findings list.";
  } else if (summary.count === 0) {
    text = "No left-out findings are recorded, but this scan did not finish as a complete code scan, so that is not a full account.";
  }
  return <p className="text-sm" role="status" data-testid="left-out-summary">{text}</p>;
}

/** Everything the scan left out of its findings list: held for a person to decide, or removed with a reason. */
export default function LeftOutTab({ detail, scan, scanId }) {
  const [view, setView] = useState("held");
  return (
    <div className="space-y-6" data-testid="left-out-tab">
      <Summary scan={scan} />
      <div role="tablist" aria-label="Kinds of left-out findings" className="flex gap-1 border-b">
        {VIEWS.map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={view === item.id}
            className={`min-h-8 px-4 py-2 text-sm font-medium border-b-2 -mb-px ${view === item.id ? "border-primary" : "border-transparent text-muted-foreground hover:text-foreground"}`}
            onClick={() => setView(item.id)}
            data-testid={`left-out-${item.id}`}
          >
            {item.label}
          </button>
        ))}
      </div>
      {view === "held" ? (
        <ReviewFindingsPanel scanId={scanId} version={detail?.version} onDecided={detail?.refresh} />
      ) : (
        <RemovedTable scanId={scanId} />
      )}
    </div>
  );
}
