import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { FileJson, FileText } from "lucide-react";

export default function FilterBar({
  exportToCSV,
  exportToJSON,
  filterOwasp,
  filterSeverity,
  setFilterOwasp,
  setFilterSeverity,
}) {
  return (
    <div className="flex gap-4 items-center flex-wrap">
      <Select value={filterSeverity} onValueChange={setFilterSeverity}>
        <SelectTrigger className="w-48" data-testid="filter-severity">
          <SelectValue placeholder="Filter by severity" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">All Severities</SelectItem>
          <SelectItem value="critical">Critical</SelectItem>
          <SelectItem value="high">High</SelectItem>
          <SelectItem value="medium">Medium</SelectItem>
          <SelectItem value="low">Low</SelectItem>
        </SelectContent>
      </Select>

      <Select value={filterOwasp} onValueChange={setFilterOwasp}>
        <SelectTrigger className="w-64" data-testid="filter-owasp">
          <SelectValue placeholder="Filter by OWASP" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="all">All OWASP Categories</SelectItem>
          <SelectItem value="A01">A01: Broken Access Control</SelectItem>
          <SelectItem value="A02">A02: Cryptographic Failures</SelectItem>
          <SelectItem value="A03">A03: Injection</SelectItem>
          <SelectItem value="A04">A04: Insecure Design</SelectItem>
          <SelectItem value="A05">A05: Security Misconfiguration</SelectItem>
          <SelectItem value="A06">A06: Vulnerable Components</SelectItem>
          <SelectItem value="A07">A07: Auth Failures</SelectItem>
          <SelectItem value="A08">A08: Data Integrity Failures</SelectItem>
          <SelectItem value="A09">A09: Logging Failures</SelectItem>
          <SelectItem value="A10">A10: SSRF</SelectItem>
        </SelectContent>
      </Select>

      <div className="ml-auto flex gap-2">
        <Button
          variant="outline"
          size="sm"
          onClick={exportToCSV}
          className="flex items-center gap-2"
        >
          <FileText className="h-4 w-4" />
          Export CSV
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={exportToJSON}
          className="flex items-center gap-2"
        >
          <FileJson className="h-4 w-4" />
          Export JSON
        </Button>
      </div>
    </div>
  );
}
