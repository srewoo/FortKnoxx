import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { FileCode } from "lucide-react";

export default function CodeQualityCard({ qualityIssues, scan }) {
  return (
    <>
      {/* Code Quality Group */}
      <Card className="border-2">
        <CardHeader className="pb-3 bg-gradient-to-br from-purple-500/10 to-pink-500/10 rounded-t-lg">
          <CardTitle className="flex items-center gap-2 text-lg">
            <FileCode className="h-5 w-5 text-purple-600 dark:text-purple-400" />
            Code Quality
          </CardTitle>
          <CardDescription>Code style, maintainability & best practices</CardDescription>
        </CardHeader>
        <CardContent className="pt-4">
          <div className="flex items-center justify-between mb-4">
            <span className="text-sm text-muted-foreground">Quality Issues</span>
            <span className="text-3xl font-bold text-purple-600 dark:text-purple-400">{scan?.quality_issues_count ?? qualityIssues.length}</span>
          </div>
          <div className="space-y-2">
            <div className="flex justify-between items-center text-sm">
              <span className="text-muted-foreground">Compliance Issues</span>
              <span className="font-medium">{scan?.compliance_issues_count || 0}</span>
            </div>
            <div className="flex justify-between items-center text-sm">
              <span className="text-muted-foreground">Files Scanned</span>
              <span className="font-medium">{scan?.total_files || 0}</span>
            </div>
            {scan?.repo_stats?.languages && scan.repo_stats.languages.length > 0 && (
              <div className="flex justify-between items-center text-sm">
                <span className="text-muted-foreground">Languages</span>
                <span className="font-medium">{scan.repo_stats.languages.join(', ')}</span>
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </>
  );
}
