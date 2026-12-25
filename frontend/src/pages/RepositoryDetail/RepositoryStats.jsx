import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";

export default function RepositoryStats({ stats }) {
  return (
    <>
      {stats && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <Card>
            <CardHeader className="pb-3">
              <CardDescription>Security Score</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex items-center gap-4">
                {stats.security_score === null ? (
                  <div className="text-sm text-muted-foreground" data-testid="security-score">Not available</div>
                ) : (
                  <>
                    <div className="text-4xl font-bold" data-testid="security-score">{stats.security_score}</div>
                    <Progress value={stats.security_score} className="flex-1" />
                  </>
                )}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardDescription>Total Vulnerabilities</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold" data-testid="total-vulns">{stats.total_vulnerabilities}</div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardDescription>Critical Issues</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold text-red-500" data-testid="critical-count">{stats.severity_distribution?.critical || 0}</div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <CardDescription>Files Scanned</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="text-4xl font-bold" data-testid="files-scanned">{stats.total_files_scanned}</div>
            </CardContent>
          </Card>
        </div>
      )}
    </>
  );
}
