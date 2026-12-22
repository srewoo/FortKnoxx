import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { AlertTriangle, Shield } from "lucide-react";

export default function SecurityIssuesCard({ scan }) {
  return (
    <>
      {/* Security Issues Group */}
      <Card className="border-2">
        <CardHeader className="pb-3 bg-gradient-to-br from-red-500/10 to-orange-500/10 rounded-t-lg">
          <CardTitle className="flex items-center gap-2 text-lg">
            <Shield className="h-5 w-5 text-red-600 dark:text-red-400" />
            Security Vulnerabilities
          </CardTitle>
          <CardDescription>Issues found that may pose security risks</CardDescription>
        </CardHeader>
        <CardContent className="pt-4">
          <div className="flex items-center justify-between mb-4">
            <span className="text-sm text-muted-foreground">Total Issues Found</span>
            <span className="text-3xl font-bold" data-testid="scan-total-issues">{scan?.vulnerabilities_count || 0}</span>
          </div>
          <div className="grid grid-cols-4 gap-2">
            <div className="text-center p-2 bg-red-500/10 rounded-lg border border-red-500/20">
              <div className="text-xs text-red-600 dark:text-red-400 font-medium">Critical</div>
              <div className="text-xl font-bold text-red-600 dark:text-red-400" data-testid="scan-critical">{scan?.critical_count || 0}</div>
            </div>
            <div className="text-center p-2 bg-orange-500/10 rounded-lg border border-orange-500/20">
              <div className="text-xs text-orange-600 dark:text-orange-400 font-medium">High</div>
              <div className="text-xl font-bold text-orange-600 dark:text-orange-400" data-testid="scan-high">{scan?.high_count || 0}</div>
            </div>
            <div className="text-center p-2 bg-yellow-500/10 rounded-lg border border-yellow-500/20">
              <div className="text-xs text-yellow-700 dark:text-yellow-400 font-medium">Medium</div>
              <div className="text-xl font-bold text-yellow-700 dark:text-yellow-400">{scan?.medium_count || 0}</div>
            </div>
            <div className="text-center p-2 bg-blue-500/10 rounded-lg border border-blue-500/20">
              <div className="text-xs text-blue-600 dark:text-blue-400 font-medium">Low</div>
              <div className="text-xl font-bold text-blue-600 dark:text-blue-400">{scan?.low_count || 0}</div>
            </div>
          </div>
          {(scan?.critical_count > 0 || scan?.high_count > 0) && (
            <div className="mt-3 p-2 bg-red-500/10 border border-red-500/20 rounded text-xs text-red-700 dark:text-red-300 flex items-center gap-1">
              <AlertTriangle className="h-3 w-3" />
              {scan?.critical_count > 0 ? 'Critical issues require immediate attention!' : 'High severity issues should be addressed soon.'}
            </div>
          )}
        </CardContent>
      </Card>
    </>
  );
}
