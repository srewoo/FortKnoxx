import { AlertTriangle, Ban, CheckCircle2, CircleDashed, Clock, Loader2, XCircle } from "lucide-react";

// How a server status reads. `tone` picks a neutral, good, warning or bad style;
// the label and icon carry the meaning, never the colour alone.
const STATUSES = {
  queued: { label: "Queued", icon: Clock, tone: "neutral", running: true },
  validating: { label: "Checking the request", icon: Loader2, tone: "neutral", running: true },
  assigned: { label: "Waiting for a runner", icon: Clock, tone: "neutral", running: true },
  pending: { label: "Waiting", icon: Clock, tone: "neutral", running: true },
  running: { label: "Running", icon: Loader2, tone: "neutral", running: true },
  scanning: { label: "Running", icon: Loader2, tone: "neutral", running: true },
  normalizing: { label: "Processing results", icon: Loader2, tone: "neutral", running: true },
  completed: { label: "Completed", icon: CheckCircle2, tone: "good" },
  partial: { label: "Incomplete: some checks did not run", icon: AlertTriangle, tone: "warning" },
  failed: { label: "Failed", icon: XCircle, tone: "bad" },
  cancelled: { label: "Cancelled before it finished", icon: Ban, tone: "warning" },
  timed_out: { label: "Timed out before it finished", icon: Clock, tone: "warning" },
  not_run: { label: "Did not run", icon: CircleDashed, tone: "warning" },
  skipped: { label: "Skipped", icon: CircleDashed, tone: "neutral" },
  unavailable: { label: "Not installed", icon: CircleDashed, tone: "warning" },
};

const TONES = {
  neutral: "text-muted-foreground",
  good: "text-green-700 dark:text-green-400",
  warning: "text-amber-700 dark:text-amber-400",
  bad: "text-destructive",
};

/** A status the UI does not know is printed as the server sent it, in a neutral style. */
export function describeStatus(value) {
  const known = STATUSES[value];
  if (known) return { running: false, ...known, known: true, className: TONES[known.tone] };
  const label = value === null || value === undefined || value === "" ? "Not recorded" : String(value);
  return { label, icon: CircleDashed, tone: "neutral", running: false, known: false, className: TONES.neutral };
}

/** What a live test says once it is no longer running. Only `completed` may read as finished. */
export function liveTestSentence(status) {
  const sentences = {
    completed: "The test has finished.",
    partial: "The test ended, but some checks did not run. Its results are incomplete.",
    failed: "The test failed. It says nothing about whether there are issues.",
    cancelled: "The test was cancelled before it finished. Its results are incomplete.",
    timed_out: "The test ran out of time before it finished. Its results are incomplete.",
  };
  return sentences[status] ?? `The test ended with the status "${describeStatus(status).label}".`;
}

/** A count for display: a missing number is not zero. */
export const shownCount = (value) => (typeof value === "number" ? value : "Not recorded");
