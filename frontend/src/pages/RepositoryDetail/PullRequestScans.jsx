import { Link } from "react-router-dom";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const RESULTS = { queued: "Waiting", running: "Scanning", normalizing: "Scanning", cancelled: "Replaced by a newer commit" };

export function resultOf(scan) {
  if (RESULTS[scan.status]) return RESULTS[scan.status];
  if (scan.status === "failed" || scan.status === "timed_out") return scan.error_message || "The scan failed";
  const found = scan.vulnerabilities_count;
  const text = found ? `${found} new problem${found === 1 ? "" : "s"}` : "No new problems";
  return scan.status === "partial" ? `${text}, but not everything could be checked` : text;
}

function ScanRow({ scan }) {
  const pull = scan.pull_request ?? {};
  const hasFindings = scan.status === "completed" || scan.status === "partial";
  return (
    <TableRow>
      <TableCell className="font-medium">{pull.number ? `#${pull.number}` : pull.head_ref || "Commit"}</TableCell>
      <TableCell className="font-mono text-sm">{(scan.commit_sha || pull.head_sha || "").slice(0, 8)}</TableCell>
      <TableCell>
        {hasFindings ? (
          <Link to={`/scan/${scan.id}`} className="underline underline-offset-4 hover:no-underline">{resultOf(scan)}</Link>
        ) : resultOf(scan)}
        {pull.report_error && (
          <p className="text-sm text-destructive">The result could not be reported. {pull.report_error}</p>
        )}
      </TableCell>
      <TableCell className="text-sm text-muted-foreground">{new Date(scan.started_at).toLocaleString()}</TableCell>
    </TableRow>
  );
}

export default function PullRequestScans({ scans }) {
  if (scans.length === 0) {
    return <p className="text-sm text-muted-foreground">No scans yet. The next one you open or update appears here.</p>;
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Request</TableHead><TableHead>Commit</TableHead><TableHead>Result</TableHead><TableHead>Started</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>{scans.map((scan) => <ScanRow key={scan.id} scan={scan} />)}</TableBody>
    </Table>
  );
}
