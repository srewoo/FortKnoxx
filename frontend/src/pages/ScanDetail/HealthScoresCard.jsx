import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Activity } from "lucide-react";
import { hasScore, SCORE_LABEL, scoreTone } from "@/lib/score";

/** 0 is a real score; only a missing one is unknown. The words never grade it: the gate does that. */
function ScoreTile({ name, score, testId, unknownLabel = "Not recorded" }) {
  const known = hasScore(score);
  return (
    <div className="text-center p-3 bg-muted/50 rounded-lg">
      <div className="text-xs text-muted-foreground mb-1 font-medium">{name}</div>
      <div className={`text-2xl font-bold tabular-nums ${scoreTone(score).text}`} data-testid={testId}>{known ? score : "–"}</div>
      <div className="text-xs text-muted-foreground mt-1">{known ? SCORE_LABEL : unknownLabel}</div>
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
    <Card>
      <CardHeader className="pb-3 border-b border-border">
        <CardTitle className="flex items-center gap-2 text-lg">
          <Activity className="h-5 w-5 text-blue-600 dark:text-blue-400" />
          Health Scores
        </CardTitle>
        <CardDescription>Scores from 0 to 100, higher is better. The release gate decides pass or fail, not these.</CardDescription>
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
