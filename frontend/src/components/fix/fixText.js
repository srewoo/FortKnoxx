import { AlertTriangle, CheckCircle2, CircleDashed, HelpCircle, XCircle } from "lucide-react";

export const SHOWN_LINES = 2000;

const STEP_NAMES = {
  applies: "The patch applies to the scanned code",
  finding_gone: "The scanner no longer reports the finding",
  tests_passed: "The repository's own tests pass",
};

const WORDS = {
  passed: { label: "Passed", icon: CheckCircle2, className: "text-green-700 dark:text-green-400" },
  failed: { label: "Failed", icon: XCircle, className: "text-destructive" },
  not_checked: { label: "Not checked", icon: CircleDashed, className: "text-muted-foreground" },
};

/** A step or status word as the server sent it; an unknown word is printed as received. */
export function word(status) {
  if (typeof status !== "string" || !status) return { label: "Not recorded", icon: CircleDashed, className: "text-muted-foreground" };
  return WORDS[status] ?? { label: status, icon: HelpCircle, className: "text-muted-foreground" };
}

export const stepName = (key) => STEP_NAMES[key] ?? key;

/**
 * The one sentence above the diff. It repeats what the server checked and never
 * says the code is fixed or safe: one scanner going quiet proves neither.
 */
export function headline(result) {
  if (result?.error) return { tone: "bad", icon: XCircle, text: "Rejected", detail: String(result.error) };
  const check = result?.verification;
  if (!check || typeof check.status !== "string" || !check.status) {
    return { tone: "warning", icon: AlertTriangle, text: "Not verified.", detail: "The server sent no record of a check on this patch." };
  }
  const reason = typeof check.reason === "string" ? check.reason : "";
  if (check.status === "verified") {
    const tests = check.steps?.tests_passed?.status;
    const scanner = check.scanner || "The scanner";
    const about = tests === "passed" ? "" : tests === "failed" ? " Tests failed." : " Tests were not run.";
    return { tone: "good", icon: CheckCircle2, text: `${scanner} no longer reports this on the patched file.${about}`, detail: "" };
  }
  if (check.status === "failed") return { tone: "bad", icon: XCircle, text: "Check failed.", detail: reason };
  if (check.status === "not_checked") return { tone: "warning", icon: AlertTriangle, text: "Not checked.", detail: reason };
  return { tone: "warning", icon: HelpCircle, text: check.status, detail: reason };
}

export const TONES = {
  good: "text-green-700 dark:text-green-400",
  bad: "text-destructive",
  warning: "text-amber-700 dark:text-amber-400",
};

/** Lines of a unified diff with the class their first character gives them. */
export function diffLines(diff) {
  const lines = String(diff ?? "").replace(/\n$/, "").split("\n");
  return lines.map((text) => {
    let kind = "context";
    if (text.startsWith("+++") || text.startsWith("---") || text.startsWith("@@")) kind = "meta";
    else if (text.startsWith("+")) kind = "added";
    else if (text.startsWith("-")) kind = "removed";
    return { kind, text };
  });
}

/** A file name for the patch; nothing from the finding is trusted as a path. */
export function patchName(finding) {
  const id = String(finding?.id ?? "finding").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 40);
  return `fortknoxx-fix-${id}.patch`;
}
