// The pipeline stages that leave a finding out of the list, as the server names them.
// "Held" findings are still stored and can be decided; "removed" ones are a read-only record.
const STAGES = {
  dataflow: { label: "Data-flow check", held: false },
  deduplication: { label: "Duplicate of another finding", held: false },
  ignore_rule: { label: "Ignore file", held: false, byRepository: true },
  inline_comment: { label: "Comment in the code", held: false, byRepository: true },
  placeholder: { label: "Placeholder value", held: false },
  path_filter: { label: "Third-party or generated path", held: false },
  low_confidence: { label: "Low confidence", held: false },
  unreadable: { label: "Could not be read", held: false },
  test_code: { label: "Test code", held: true },
  memory: { label: "Earlier decision", held: true },
  model_review: { label: "AI review", held: true },
  evidence_gate: { label: "Not enough evidence", held: true },
};

/** A stage this screen does not know is printed as the server sent it, and treated as removed. */
export function describeStage(stage) {
  const known = STAGES[stage];
  if (known) return { byRepository: false, ...known, known: true };
  const label = stage === null || stage === undefined || stage === "" ? "Not recorded" : String(stage);
  return { label, held: false, byRepository: false, known: false };
}

export const BY_REPOSITORY = "Hidden by the scanned repository itself";

/** Stage counts of removed findings only, in the order the server sent them. */
export function removedCounts(countsByStage) {
  return Object.entries(countsByStage ?? {}).filter(([stage]) => !describeStage(stage).held);
}

export const removedTotal = (countsByStage) => removedCounts(countsByStage).reduce((sum, [, n]) => sum + n, 0);

/**
 * What the scan says about findings it left out.
 * `nothing` is true only when a finished code scan recorded that it left nothing out.
 */
export function leftOutSummary(scan) {
  const total = scan?.hidden_total;
  const other = (scan?.suppressed_count ?? 0) + (scan?.review_count ?? 0);
  if (typeof total !== "number") {
    return { recorded: false, nothing: false, count: other > 0 ? other : null };
  }
  const isCodeScan = scan.scan_type === null || scan.scan_type === undefined || scan.scan_type === "";
  const nothing = scan.status === "completed" && isCodeScan && total === 0 && other === 0;
  return { recorded: true, nothing, count: Math.max(total, other) };
}
