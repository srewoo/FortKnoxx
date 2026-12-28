import { Link } from "react-router-dom";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { describeStatus, shownCount } from "@/lib/status";
import { failureText, shortDigest } from "./imageText";

function Status({ row }) {
  const status = describeStatus(row.status);
  const Icon = status.icon;
  return (
    <div className="space-y-1">
      <span className={`inline-flex items-center gap-1 ${status.className}`}><Icon className={`h-4 w-4 ${status.running ? "animate-spin" : ""}`} />{status.label}</span>
      {row.status === "failed" && (
        <div className="text-xs text-muted-foreground">{row.image.failure ? failureText(row.image.failure) : row.error_message ?? "No reason was recorded"}. This says nothing about the image.</div>
      )}
    </div>
  );
}

function Digest({ image, status }) {
  if (image.digest) return <span className="font-mono text-xs" title={image.digest}>{shortDigest(image.digest)}</span>;
  if (status === "completed" && image.image_id) {
    return <span className="text-xs">Not reported by the registry. Image id <span className="font-mono" title={image.image_id}>{shortDigest(image.image_id)}</span></span>;
  }
  return <span className="text-xs text-muted-foreground">{status === "completed" ? "Not recorded" : "Not scanned"}</span>;
}

const Count = ({ value }) => <TableCell className="text-right tabular-nums">{shownCount(value)}</TableCell>;

/** One row per scan of an image: what was asked for, what the registry served, how it ended. */
export default function ImageRows({ rows }) {
  return (
    <Table data-testid="image-rows">
      <TableHeader>
        <TableRow>
          <TableHead>Image</TableHead><TableHead>Digest scanned</TableHead><TableHead>Status</TableHead>
          <TableHead className="text-right">Critical</TableHead><TableHead className="text-right">High</TableHead>
          <TableHead className="text-right">All</TableHead><TableHead>Started</TableHead><TableHead />
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.id} data-testid={`image-${row.id}`}>
            <TableCell className="max-w-xs font-mono text-xs break-all">{row.image.reference}</TableCell>
            <TableCell><Digest image={row.image} status={row.status} /></TableCell>
            <TableCell><Status row={row} /></TableCell>
            <Count value={row.critical_count} /><Count value={row.high_count} /><Count value={row.vulnerabilities_count} />
            <TableCell className="whitespace-nowrap text-xs">{row.started_at ? new Date(row.started_at).toLocaleString() : "Not recorded"}</TableCell>
            <TableCell><Link className="text-sm underline" to={`/scan/${row.id}`}>Open results</Link></TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
