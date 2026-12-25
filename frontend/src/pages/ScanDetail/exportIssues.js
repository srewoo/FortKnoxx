import { toast } from "sonner";

// A spreadsheet runs a cell that starts with one of these as a formula. Scanned code
// chooses titles, paths and descriptions, so such a cell is made plain text.
const FORMULA_START = /^[=+\-@\t\r\n\uFF1D\uFF0B\uFF0D\uFF20]/;

/** One CSV cell: quoted, quotes doubled, and never a formula. */
export const csvCell = (value) => {
  const text = String(value ?? "");
  const safe = FORMULA_START.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
};

export const exportToCSV = ({ filteredVulns, scanId }) => {
  const headers = ["Title", "Severity", "OWASP Category", "File Path", "Line", "Detected By", "Description", "CWE", "Issue Type"];
  const rows = filteredVulns.map(vuln => [
    vuln.title || "",
    vuln.severity || "",
    vuln.owasp_category || "",
    vuln.file_path || "",
    vuln.line_start || "",
    vuln.detected_by || "",
    vuln.description || "",
    vuln.cwe || "",
    vuln.issue_type || "security"
  ]);

  const csvContent = [
    headers.join(","),
    ...rows.map(row => row.map(csvCell).join(","))
  ].join("\n");

  const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `scan_${scanId}_export_${new Date().toISOString().split('T')[0]}.csv`;
  link.click();
  toast.success("CSV file downloaded!");
};

export const exportToJSON = ({ filteredVulns, scanId, filterSeverity, filterType, filterOwasp, filterScanner }) => {
  const exportData = {
    scan_id: scanId,
    export_date: new Date().toISOString(),
    filters: {
      severity: filterSeverity,
      type: filterType,
      owasp: filterOwasp,
      scanners: filterScanner
    },
    total_issues: filteredVulns.length,
    issues: filteredVulns
  };

  const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `scan_${scanId}_export_${new Date().toISOString().split('T')[0]}.json`;
  link.click();
  toast.success("JSON file downloaded!");
};
