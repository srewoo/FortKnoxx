import CodeQualityCard from "./CodeQualityCard";
import HealthScoresCard from "./HealthScoresCard";
import SecurityIssuesCard from "./SecurityIssuesCard";

export default function ScanSummaryCards({ complianceIssues, qualityIssues, scan }) {
  return (
    <>
      {/* Grouped Scan Results Display */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <HealthScoresCard complianceIssues={complianceIssues} scan={scan} />

        <SecurityIssuesCard scan={scan} />

        <CodeQualityCard qualityIssues={qualityIssues} scan={scan} />
      </div>
    </>
  );
}
