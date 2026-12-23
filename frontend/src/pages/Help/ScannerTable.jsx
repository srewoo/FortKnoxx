import { useState } from "react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import facts from "./helpFacts.json";

const { scanners } = facts;
const GROUPS = [...new Set(scanners.map((s) => s.group))];
const matches = (scanner, query) =>
  [scanner.name, scanner.group, scanner.finds, scanner.needs].join(" ").toLowerCase().includes(query.trim().toLowerCase());

export default function ScannerTable() {
  const [query, setQuery] = useState("");
  const shown = scanners.filter((s) => matches(s, query));

  return (
    <div className="space-y-4">
      <div className="max-w-sm space-y-2">
        <Label htmlFor="scanner-search">Find a scanner</Label>
        <Input
          id="scanner-search"
          type="search"
          placeholder="Name, language or problem"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      <p className="sr-only" role="status">Scanners shown: {shown.length}</p>
      {shown.length === 0 && <p className="text-sm text-muted-foreground">No scanner matches “{query}”.</p>}
      {GROUPS.filter((g) => shown.some((s) => s.group === g)).map((group) => (
        <div key={group} className="rounded-md border">
          <Table className="table-fixed">
            <caption className="caption-top border-b bg-muted/50 px-2 py-2 text-left text-sm font-medium">{group}</caption>
            <colgroup><col className="w-28 sm:w-48" /><col /><col className="w-14 sm:w-28" /></colgroup>
            <TableHeader className="sr-only">
              <TableRow><TableHead>Scanner</TableHead><TableHead>Finds</TableHead><TableHead>Default</TableHead></TableRow>
            </TableHeader>
            <TableBody>
              {shown.filter((s) => s.group === group).map((s) => (
                <TableRow key={s.flag}>
                  <TableCell className="align-top font-medium">{s.name}</TableCell>
                  <TableCell className="align-top">
                    {s.finds}
                    {s.experimental && <div className="text-muted-foreground">Experimental: results may be unreliable</div>}
                    {s.needs && <div className="text-muted-foreground">Needs: {s.needs}</div>}
                  </TableCell>
                  <TableCell className="text-right align-top text-muted-foreground">
                    {s.on ? "On" : "Off"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      ))}
    </div>
  );
}
