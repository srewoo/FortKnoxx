import { Download, Eye, PenLine } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useAuth } from "@/lib/auth";

const STATUS = {
  draft: "Draft: not reviewed",
  signed: "Signed",
  superseded: "Replaced by a signed version",
};

/** One row per stored version. An unknown status is printed as the server sent it. */
export default function ReportVersions({ rows, total, onPreview, onDownload, onSign, busy }) {
  const { can } = useAuth();
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground" role="status" data-testid="report-count">
        Showing {rows.length} of {typeof total === "number" ? total : "an unknown number of"} versions, newest first.
      </p>
      <Table data-testid="report-versions">
        <TableHeader>
          <TableRow>
            <TableHead className="w-20">Version</TableHead>
            <TableHead>State</TableHead>
            <TableHead>Made</TableHead>
            <TableHead>Reviewer</TableHead>
            <TableHead className="text-right">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((row) => (
            <TableRow key={row.id} data-testid={`report-row-${row.version}`}>
              <TableCell className="font-mono tabular-nums">{row.version}</TableCell>
              <TableCell>
                {STATUS[row.status] ?? String(row.status)}
                {row.stale && (
                  <Badge variant="outline" className="ml-2" data-testid={`report-stale-${row.version}`}>
                    Out of date: findings were decided since
                  </Badge>
                )}
              </TableCell>
              <TableCell className="font-mono text-xs">{row.created_at ?? "Not recorded"}</TableCell>
              <TableCell>{row.reviewer_name ?? "None"}</TableCell>
              <TableCell>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => onPreview(row)}>
                    <Eye className="mr-1 h-4 w-4" />Preview
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => onDownload(row, "html")}>
                    <Download className="mr-1 h-4 w-4" />HTML
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => onDownload(row, "pdf")}>
                    <Download className="mr-1 h-4 w-4" />PDF
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => onDownload(row, "json")}>
                    <Download className="mr-1 h-4 w-4" />JSON
                  </Button>
                  {row.status === "draft" && !row.stale && can("report:sign") && (
                    <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => onSign(row)}>
                      <PenLine className="mr-1 h-4 w-4" />Review and sign
                    </Button>
                  )}
                </div>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
