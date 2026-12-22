import CodeQualityCard from "./CodeQualityCard";
import HealthScoresCard from "./HealthScoresCard";
import SecurityIssuesCard from "./SecurityIssuesCard";

export default function ScanSummaryCards({ qualityIssues, scan }) {
  return (
    <>
      {/* Grouped Scan Results Display */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <HealthScoresCard scan={scan} />

        <SecurityIssuesCard scan={scan} />

        <CodeQualityCard qualityIssues={qualityIssues} scan={scan} />
      </div>
    </>
  );
}
