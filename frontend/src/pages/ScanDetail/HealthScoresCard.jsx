import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Activity } from "lucide-react";

const grade = (score) => {
  if (score >= 70) return { color: "text-green-500", label: "✓ Good" };
  if (score >= 40) return { color: "text-yellow-500", label: "⚠ Fair" };
  return { color: "text-red-500", label: "✗ Poor" };
};

/** 0 is a real (bad) score; only a missing one is unknown. */
function ScoreTile({ name, score, testId, unknownLabel = "Not available" }) {
  const known = typeof score === "number";
  const { color, label } = known ? grade(score) : { color: "text-muted-foreground", label: unknownLabel };
  return (
    <div className="text-center p-3 bg-muted/50 rounded-lg">
      <div className="text-xs text-muted-foreground mb-1 font-medium">{name}</div>
      <div className={`text-2xl font-bold ${color}`} data-testid={testId}>{known ? score : "–"}</div>
      <div className="text-xs text-muted-foreground mt-1">{label}</div>
    </div>
  );
}

export default function HealthScoresCard({ complianceIssues = [], scan }) {
  // No licence could be read: that is neither a pass nor a fail.
  // Older scans stored one issue per package and graded them 0.
  const licencesUnknown =
    complianceIssues.length > 0 &&
    (scan?.compliance_score == null || complianceIssues.every((i) => i.license_risk === "unknown" && !i.packages));
  return (
    <Card className="border-2">
      <CardHeader className="pb-3 bg-gradient-to-br from-blue-500/10 to-indigo-500/10 rounded-t-lg">
        <CardTitle className="flex items-center gap-2 text-lg">
          <Activity className="h-5 w-5 text-blue-600 dark:text-blue-400" />
          Health Scores
        </CardTitle>
        <CardDescription>Overall health metrics (0-100, higher is better)</CardDescription>
      </CardHeader>
      <CardContent className="pt-4">
        <div className="grid grid-cols-3 gap-4">
          <ScoreTile name="Security" score={scan?.security_score} testId="scan-security-score" />
          <ScoreTile name="Quality" score={scan?.quality_score} testId="scan-quality-score" />
          <ScoreTile
            name="Compliance"
            score={licencesUnknown ? null : scan?.compliance_score}
            testId="scan-compliance-score"
            unknownLabel={licencesUnknown ? "Licenses not detected" : undefined}
          />
        </div>
      </CardContent>
    </Card>
  );
}
