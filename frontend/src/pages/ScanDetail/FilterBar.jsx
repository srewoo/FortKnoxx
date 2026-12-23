import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { FileJson, FileText } from "lucide-react";

const SEVERITIES = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];
const TYPES = [["security", "Security"], ["quality", "Code quality"], ["compliance", "Compliance"]];

function CountedSelect({ allLabel, counts, label, onChange, options, testId, value }) {
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger className="w-48" aria-label={label} data-testid={testId}>
        <SelectValue placeholder={label} />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="all">{allLabel}</SelectItem>
        {options.map(([id, name]) => (
          <SelectItem key={id} value={id}>{name} ({counts[id] || 0})</SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

export default function FilterBar({
  counts,
  exportToCSV,
  exportToJSON,
  filterOwasp,
  filterSeverity,
  filterType,
  setFilterOwasp,
  setFilterSeverity,
  setFilterType,
}) {
  return (
    <div className="flex gap-3 items-center flex-wrap">
      <CountedSelect
        allLabel="All Severities"
        counts={counts.severity}
        label="Filter by severity"
        onChange={setFilterSeverity}
        options={SEVERITIES}
        testId="filter-severity"
        value={filterSeverity}
      />
      <CountedSelect
        allLabel="All Types"
        counts={counts.type}
        label="Filter by type"
        onChange={setFilterType}
        options={TYPES}
        testId="filter-type"
        value={filterType}
      />

      <Select value={filterOwasp} onValueChange={setFilterOwasp}>
        <SelectTrigger className="w-64" aria-label="Filter by OWASP category" data-testid="filter-owasp">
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
