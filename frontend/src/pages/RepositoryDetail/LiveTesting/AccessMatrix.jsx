import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Can } from "@/lib/auth";

const ROLES = [["anonymous", "Not signed in"], ["other_user", "Another user"], ["admin", "Administrator"]];

// Access that opened since the approved state: what a reviewer has to look at first.
export function openedSince(latest, baseline) {
  if (!baseline) return new Set();
  const before = Object.fromEntries(baseline.cells.map((c) => [c.endpoint, c.roles]));
  return new Set(
    latest.cells.flatMap((c) => Object.entries(c.roles)
      .filter(([role, now]) => now === "allowed" && role !== "admin" && before[c.endpoint]?.[role] !== "allowed")
      .map(([role]) => `${c.endpoint} ${role}`))
  );
}

function Cell({ isNew, value }) {
  if (!value) return <TableCell className="text-muted-foreground">Not tested</TableCell>;
  const isOpen = value === "allowed";
  return (
    <TableCell className={isOpen ? "font-medium" : "text-muted-foreground"}>
      {isOpen ? "Can reach it" : "Refused"}{isNew && <span className="ml-1 text-destructive">(new)</span>}
    </TableCell>
  );
}

function Approve({ busy, onApprove }) {
  const [reason, setReason] = useState("");
  const submit = (event) => {
    event.preventDefault();
    onApprove(reason.trim());
  };
  return (
    <form onSubmit={submit} className="space-y-2">
      <Label htmlFor="baseline-reason">Is this how access should be? Say why, and later scans fail if more opens up</Label>
      <div className="flex flex-wrap gap-2">
        <Input id="baseline-reason" className="max-w-md flex-1" value={reason} onChange={(e) => setReason(e.target.value)} minLength={10} maxLength={1000} required />
        <Button type="submit" variant="outline" disabled={busy}>Approve</Button>
      </div>
    </form>
  );
}

export default function AccessMatrix({ baseline, busy, latest, onApprove }) {
  if (!latest) {
    return <p className="text-sm text-muted-foreground">Appears after the first live test with two test users.</p>;
  }
  const opened = openedSince(latest, baseline);
  const roles = ROLES.filter(([id]) => latest.cells.some((c) => c.roles[id]));
  return (
    <div className="space-y-6">
      {baseline && (
        <p className="text-sm">
          {opened.size ? `${opened.size} more than approved on` : "Unchanged since it was approved on"} {new Date(baseline.created_at).toLocaleDateString()}.
        </p>
      )}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Someone&apos;s data or an admin function at</TableHead>
            {roles.map(([id, label]) => <TableHead key={id}>{label}</TableHead>)}
          </TableRow>
        </TableHeader>
        <TableBody>
          {latest.cells.map((c) => (
            <TableRow key={c.endpoint}>
              <TableCell className="break-all font-mono text-sm">{c.endpoint}</TableCell>
              {roles.map(([id]) => <Cell key={id} value={c.roles[id]} isNew={opened.has(`${c.endpoint} ${id}`)} />)}
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {(!baseline || opened.size > 0) && (
        <Can permission="approval:create"><Approve busy={busy} onApprove={onApprove} /></Can>
      )}
    </div>
  );
}
