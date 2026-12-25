import { AlertTriangle, CheckCircle2, CircleDashed, HelpCircle, XCircle } from "lucide-react";
import { scanKind } from "@/lib/scanType";

const TONES = {
  good: "text-green-700 dark:text-green-400",
  bad: "text-destructive",
  warning: "text-amber-700 dark:text-amber-400",
  neutral: "text-muted-foreground",
};

/** A server from before `outcome` existed only says passed or not. */
function outcomeOf(gate) {
  if (typeof gate.outcome === "string" && gate.outcome) return gate.outcome;
  if (gate.passed === true) return "passed";
  if (gate.passed === false) return "not_passed";
  return "";
}

/**
 * How the server's gate result reads. Nothing here decides the result: it only
 * chooses words for the value received. An unknown value is printed as sent.
 */
export function gateHeadline(gate, scan) {
  const outcome = outcomeOf(gate);
  const kind = scanKind(scan);
  const tone = (name, label, icon) => ({ outcome, label, icon, className: TONES[name] });
  if (outcome === "passed") {
    // A live or agent test only ran the checks that were asked for.
    if (kind === "live" || kind === "agent") return tone("good", "No blocking findings from the checks that ran", CheckCircle2);
    return tone("good", "Passed", CheckCircle2);
  }
  if (outcome === "failed") return tone("bad", "Failed", XCircle);
  if (outcome === "undecided") return tone("warning", "Not passed: could not be decided", AlertTriangle);
  if (outcome === "not_passed") return tone("bad", "Not passed", XCircle);
  if (outcome === "") return tone("neutral", "Not recorded", CircleDashed);
  return tone("neutral", outcome, HelpCircle);
}

/** "critical, high" from the policy the server applied; null when it sent none. */
export function failsOn(gate) {
  const severities = gate?.policy?.fail_on_severities;
  return Array.isArray(severities) && severities.length > 0 ? severities.join(", ") : null;
}

export function shownTime(value) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}
