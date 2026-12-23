import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CardContent } from "@/components/ui/card";
import { GitBranch, Trash2 } from "lucide-react";
import { Can } from "@/lib/auth";
import UpdateRepositoryButton from "./UpdateRepositoryButton";

export default function RepositoryListRow({ deleteRepository, getSeverityColor, repo, updateRepository }) {
  return (
    <CardContent className="py-4">
      <div className="flex items-center gap-6">
        <div className="flex items-center gap-3 flex-1 min-w-0">
          <GitBranch className="h-5 w-5 flex-shrink-0" />
          <div className="flex-1 min-w-0">
            <div className="font-semibold truncate">{repo.name}</div>
            <div className="text-sm text-muted-foreground truncate">{repo.url}</div>
          </div>
        </div>

        {repo.security_score !== null && repo.security_score !== undefined ? (
          <div className="flex items-center gap-2">
            <span className="text-sm text-muted-foreground">Score:</span>
            <span className={`text-xl font-bold ${repo.security_score >= 90 ? 'text-green-500' : repo.security_score >= 70 ? 'text-amber-500' : 'text-red-500'}`}>
              {repo.security_score}
            </span>
          </div>
        ) : (
          <span className="text-sm text-muted-foreground">No scan yet</span>
        )}

        {repo.critical_count > 0 && (
          <span className="flex items-center gap-1 text-red-500 font-medium text-sm">
            <span className="w-2 h-2 rounded-full bg-red-500" />
            {repo.critical_count} Critical
          </span>
        )}

        <div className="text-sm text-muted-foreground">
          {repo.branch}
        </div>

        <Badge className={getSeverityColor(repo.scan_status)} data-testid={`repo-status-${repo.id}`}>
          {repo.scan_status}
        </Badge>

        <UpdateRepositoryButton repo={repo} size="sm" updateRepository={updateRepository} />

        <Can permission="repo:delete">
          <Button
            variant="ghost"
            size="icon"
            className="text-muted-foreground hover:text-destructive h-8 w-8 flex-shrink-0"
            onClick={(e) => deleteRepository(e, repo.id, repo.name)}
            data-testid={`delete-repo-${repo.id}`}
          >
            <Trash2 className="h-4 w-4" />
          </Button>
        </Can>
      </div>
    </CardContent>
  );
}
