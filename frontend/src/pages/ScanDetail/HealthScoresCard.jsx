import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Activity } from "lucide-react";

export default function HealthScoresCard({ scan }) {
  return (
    <>
      {/* Health Scores Group */}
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
            <div className="text-center p-3 bg-muted/50 rounded-lg">
              <div className="text-xs text-muted-foreground mb-1 font-medium">Security</div>
              <div className={`text-2xl font-bold ${(scan?.security_score || 0) >= 70 ? 'text-green-500' : (scan?.security_score || 0) >= 40 ? 'text-yellow-500' : 'text-red-500'}`} data-testid="scan-security-score">
                {scan?.security_score || 0}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {(scan?.security_score || 0) >= 70 ? '✓ Good' : (scan?.security_score || 0) >= 40 ? '⚠ Fair' : '✗ Poor'}
              </div>
            </div>
            <div className="text-center p-3 bg-muted/50 rounded-lg">
              <div className="text-xs text-muted-foreground mb-1 font-medium">Quality</div>
              <div className={`text-2xl font-bold ${(scan?.quality_score || 100) >= 70 ? 'text-green-500' : (scan?.quality_score || 100) >= 40 ? 'text-yellow-500' : 'text-red-500'}`}>
                {scan?.quality_score || 100}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {(scan?.quality_score || 100) >= 70 ? '✓ Good' : (scan?.quality_score || 100) >= 40 ? '⚠ Fair' : '✗ Poor'}
              </div>
            </div>
            <div className="text-center p-3 bg-muted/50 rounded-lg">
              <div className="text-xs text-muted-foreground mb-1 font-medium">Compliance</div>
              <div className={`text-2xl font-bold ${(scan?.compliance_score || 100) >= 70 ? 'text-green-500' : (scan?.compliance_score || 100) >= 40 ? 'text-yellow-500' : 'text-red-500'}`}>
                {scan?.compliance_score || 100}
              </div>
              <div className="text-xs text-muted-foreground mt-1">
                {(scan?.compliance_score || 100) >= 70 ? '✓ Good' : (scan?.compliance_score || 100) >= 40 ? '⚠ Fair' : '✗ Poor'}
              </div>
            </div>
          </div>
        </CardContent>
      </Card>
    </>
  );
}
