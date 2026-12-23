/** Review verdicts as the finding statuses PATCH /findings/{id} accepts. */
export const VERDICT_UPDATES = {
  true_positive: { status: "confirmed" },
  likely_fp: { status: "false_positive", reason: "Marked as a false positive in code review" },
  needs_context: { status: "needs_triage" },
};
