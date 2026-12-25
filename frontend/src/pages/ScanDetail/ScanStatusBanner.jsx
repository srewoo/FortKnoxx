import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { formatScannerName } from "@/lib/format";
import { isStillGoing } from "./scanState";

const TITLES = {
  partial: "This scan is incomplete",
  failed: "This scan failed",
  cancelled: "This scan was cancelled",
  timed_out: "This scan ran out of time",
};

/** Settings the repository wrote and the scan refused: not a scanner that stopped, and worth saying on any ending. */
function IgnoredSettings({ reasons }) {
  if (reasons.length === 0) return null;
  return (
    <Alert data-testid="scan-ignored-settings">
      <AlertTitle>Some repository settings were not used</AlertTitle>
      <AlertDescription>
        <ul>
          {reasons.map(({ scanner, reason }) => (
            <li key={`${scanner}: ${reason}`}>{`${scanner}: ${reason}`}</li>
          ))}
        </ul>
      </AlertDescription>
    </Alert>
  );
}

const IGNORE_FILE = "repository_ignore_file";
const isGap = (reason) => reason.kind !== "config" && reason.reason !== "links_removed" && reason.reason !== IGNORE_FILE;

/** The repository narrowing its own scan: said on every ending, a finished one too. */
function IgnoreFiles({ notes }) {
  if (notes.length === 0) return null;
  return (
    <Alert data-testid="scan-ignore-files">
      <AlertTitle>This repository told some checks what to leave out</AlertTitle>
      <AlertDescription>
        {notes.map((note) => (
          <p key={note}>{note}</p>
        ))}
      </AlertDescription>
    </Alert>
  );
}

/** Says how the scan ended before any number is read: an incomplete scan must never look like a clean one. */
function EndingBanner({ scan, failures }) {
  const status = scan?.status;
  if (!status || status === "completed") return null;
  if (isStillGoing(status)) {
    return (
      <Alert data-testid="scan-status-banner">
        <AlertTitle>This scan is still running</AlertTitle>
        <AlertDescription>The numbers below are not final. Load the page again when it has ended.</AlertDescription>
      </Alert>
    );
  }
  const broken = [...new Set(failures.map((reason) => formatScannerName(reason.scanner)))];
  return (
    <Alert variant={status === "partial" ? "default" : "destructive"} data-testid="scan-status-banner">
      <AlertTitle>{TITLES[status] ?? `This scan ended as ${status}`}</AlertTitle>
      <AlertDescription>
        {scan.error_message && <p>{scan.error_message}</p>}
        {broken.length > 0 && <p>Did not run to the end: {broken.join(", ")}. What they would have found is missing.</p>}
        <p>{status === "partial" ? "Findings below are real, but the list is not complete." : "It says nothing about whether there are issues."}</p>
      </AlertDescription>
    </Alert>
  );
}

function accessLine(suite) {
  if (typeof suite?.tests_run !== "number") return null;
  const count = (list) => (list ?? []).length;
  return `Access tests: ${suite.tests_run} planned, ${suite.tests_skipped ?? 0} skipped, ${count(suite.tests_errored)} failed to run, ${count(suite.inconclusive)} could not be decided.`;
}

/** Shown for every status: a finished scan can still have left test data on the target. */
function Warnings({ warnings }) {
  if (!warnings?.length) return null;
  return (
    <Alert data-testid="scan-warnings">
      <AlertTitle>Check before closing this scan</AlertTitle>
      <AlertDescription>
        <ul className="list-disc pl-4">
          {warnings.map((warning) => (
            <li key={warning}>{warning}</li>
          ))}
        </ul>
      </AlertDescription>
    </Alert>
  );
}

export default function ScanStatusBanner({ scan }) {
  const access = accessLine(scan?.access_suite);
  const reasons = scan?.status_reasons ?? [];
  return (
    <>
      <EndingBanner scan={scan} failures={reasons.filter(isGap)} />
      <IgnoreFiles notes={reasons.filter((reason) => reason.reason === IGNORE_FILE).map((reason) => reason.detail)} />
      <IgnoredSettings reasons={reasons.filter((reason) => reason.kind === "config")} />
      <Warnings warnings={scan?.warnings} />
      {access && <p className="text-sm text-muted-foreground" data-testid="scan-access-summary">{access}</p>}
    </>
  );
}
