import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { truncateText } from "@/lib/format";
import { GitBranch, Trash2 } from "lucide-react";
import { Can } from "@/lib/auth";
import UpdateRepositoryButton from "./UpdateRepositoryButton";

export default function RepositoryGridContent({ deleteRepository, getSeverityColor, navigate, repo, updateRepository }) {
  return (
    <>
          <CardHeader>
            <div className="flex items-start justify-between">
              <div className="flex-1 min-w-0">
                <CardTitle className="flex items-center gap-2">
                  <GitBranch className="h-5 w-5" />
                  {truncateText(repo.name, 15)}
                </CardTitle>
                <CardDescription className="mt-1 truncate">{repo.url}</CardDescription>
              </div>
              <div className="flex items-center gap-2">
                <Badge className={getSeverityColor(repo.scan_status)} data-testid={`repo-status-${repo.id}`}>
                  {repo.scan_status}
                </Badge>
                <Can permission="repo:delete">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="text-muted-foreground hover:text-destructive h-8 w-8"
                    onClick={(e) => deleteRepository(e, repo.id, repo.name)}
                    data-testid={`delete-repo-${repo.id}`}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </Can>
              </div>
            </div>
          </CardHeader>
          <CardContent>
        <div className="space-y-3">
          {/* Security Score Display */}
          {repo.security_score !== null && repo.security_score !== undefined ? (
            <div className="flex items-center justify-between p-3 rounded-lg" style={{
              backgroundColor: repo.security_score >= 90 ? 'rgba(34, 197, 94, 0.1)' :
                repo.security_score >= 70 ? 'rgba(245, 158, 11, 0.1)' :
                  'rgba(239, 68, 68, 0.1)'
            }}>
              <span className="text-sm font-medium">Security Score</span>
              <div className="flex items-center gap-2">
                <span className={`text-2xl font-bold ${repo.security_score >= 90 ? 'text-green-500' :
                  repo.security_score >= 70 ? 'text-amber-500' :
                    'text-red-500'
                  }`}>
                  {repo.security_score}
                </span>
                <div className={`w-3 h-3 rounded-full ${repo.security_score >= 90 ? 'bg-green-500' :
                  repo.security_score >= 70 ? 'bg-amber-500' :
                    'bg-red-500'
                  }`} />
              </div>
            </div>
          ) : (
            <div className="flex items-center justify-between p-3 rounded-lg bg-muted/50">
              <span className="text-sm font-medium text-muted-foreground">Security Score</span>
              <span className="text-sm text-muted-foreground">No scan yet</span>
            </div>
          )}

          {/* Vulnerability Summary */}
          {repo.security_score !== null && (
            <div className="flex items-center gap-4 text-xs">
              {repo.critical_count > 0 && (
                <span className="flex items-center gap-1 text-red-500 font-medium">
                  <span className="w-2 h-2 rounded-full bg-red-500" />
                  {repo.critical_count} Critical
                </span>
              )}
              {repo.high_count > 0 && (
                <span className="flex items-center gap-1 text-orange-500 font-medium">
                  <span className="w-2 h-2 rounded-full bg-orange-500" />
                  {repo.high_count} High
                </span>
              )}
              {repo.vulnerabilities_count > 0 && (
                <span className="text-muted-foreground">
                  {repo.vulnerabilities_count} Total
                </span>
              )}
            </div>
          )}

          <Separator />
          <div className="flex items-center justify-between text-sm">
            <span className="text-muted-foreground">Branch</span>
            <span className="font-medium">{repo.branch}</span>
          </div>
          <div className="flex items-center justify-between text-sm">
            <span className="text-muted-foreground">Last Scan</span>
            <span className="font-medium">
              {repo.last_scan ? new Date(repo.last_scan).toLocaleDateString() : "Never"}
            </span>
          </div>
          <Separator />
          <div className="flex flex-wrap gap-2">
            <UpdateRepositoryButton className="flex-1" repo={repo} updateRepository={updateRepository} />
            <Button className="flex-1" variant="outline" onClick={(e) => { e.stopPropagation(); navigate(`/repository/${repo.id}`); }} data-testid={`view-details-${repo.id}`}>
              View Details
            </Button>
          </div>
        </div>
      </CardContent>
    </>
  );
}
