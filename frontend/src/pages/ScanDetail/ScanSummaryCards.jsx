import { hasHealthCards } from "@/lib/scanType";
import CodeQualityCard from "./CodeQualityCard";
import HealthScoresCard from "./HealthScoresCard";
import SecurityIssuesCard from "./SecurityIssuesCard";

/**
 * Health scores and code-quality numbers are computed for scans of the code only.
 * A live or agent test has none, so the cards are left out instead of showing a default.
 */
export default function ScanSummaryCards({ complianceIssues, qualityIssues, scan }) {
  if (!hasHealthCards(scan)) {
    return (
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6" data-testid="scan-summary-live">
        <SecurityIssuesCard scan={scan} />
      </div>
    );
  }
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <HealthScoresCard complianceIssues={complianceIssues} scan={scan} />

      <SecurityIssuesCard scan={scan} />

      <CodeQualityCard qualityIssues={qualityIssues} scan={scan} />
    </div>
  );
}
