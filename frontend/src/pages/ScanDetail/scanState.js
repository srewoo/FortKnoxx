// What an empty findings list means depends on how the scan ended: only a finished scan can say "no issues".

const STILL_GOING = ["queued", "validating", "assigned", "running", "normalizing", "pending", "scanning"];
const NO_RESULT = ["failed", "cancelled", "timed_out"];

/** @returns {{ text: string, clean: boolean }} */
export function emptyFindings(status) {
  if (STILL_GOING.includes(status)) {
    return { text: "This scan is still running. Findings appear here when it ends.", clean: false };
  }
  if (NO_RESULT.includes(status)) {
    return { text: "This scan did not finish, so it says nothing about issues. Run it again.", clean: false };
  }
  if (status === "partial") {
    return { text: "No issues in the checks that ran. Some checks did not run: see the scanner results above.", clean: false };
  }
  return { text: "This scan found no issues.", clean: true };
}

export const isStillGoing = (status) => STILL_GOING.includes(status);
