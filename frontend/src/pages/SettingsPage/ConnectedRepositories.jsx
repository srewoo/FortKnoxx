import { Button } from "@/components/ui/button";
import { ExternalLink, GitBranch, Trash2 } from "lucide-react";

export default function ConnectedRepositories({ connectedRepos, removeRepository }) {
  return (
    <>
      {/* Connected Repositories */}
      <div className="space-y-4">
        <div className="font-semibold text-sm text-muted-foreground">Connected Repositories</div>

        {connectedRepos.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No repositories connected. Use the "Repos" button above to browse and add repositories.
          </p>
        ) : (
          <div className="space-y-2">
            {connectedRepos.map((repo, idx) => (
              <div key={idx} className="flex items-center justify-between p-3 border rounded-lg">
                <div className="flex items-center gap-3">
                  <GitBranch className="h-4 w-4 text-muted-foreground" />
                  <div>
                    <div className="font-medium">{repo.full_name}</div>
                    <div className="text-xs text-muted-foreground">
                      {repo.default_branch} • {repo.private ? "Private" : "Public"}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="outline" size="sm" asChild>
                    <a href={repo.clone_url.replace('.git', '')} target="_blank" rel="noopener noreferrer">
                      <ExternalLink className="h-4 w-4" />
                    </a>
                  </Button>
                  <Button variant="destructive" size="sm" onClick={() => removeRepository(repo.repo_id)}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
