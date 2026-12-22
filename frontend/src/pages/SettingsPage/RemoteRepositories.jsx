import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { CheckCircle, Plus, Search, XCircle } from "lucide-react";

export default function RemoteRepositories({
  addRepository,
  connectedRepos,
  remoteRepos,
  remoteReposProvider,
  repoSearchQuery,
  setRemoteRepos,
  setRemoteReposProvider,
  setRepoSearchQuery,
}) {
  return (
    <>
      {/* Remote Repositories Browser */}
      {remoteRepos.length > 0 && (
        <>
          <Separator />
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-sm text-muted-foreground">
                Available {remoteReposProvider === "gitlab" ? "GitLab" : "GitHub"} Repositories ({remoteRepos.length})
              </div>
              <Button variant="ghost" size="sm" onClick={() => { setRemoteRepos([]); setRepoSearchQuery(""); setRemoteReposProvider(null); }}>
                <XCircle className="h-4 w-4 mr-1" /> Close
              </Button>
            </div>
            {/* Search Input */}
            <div className="relative">
              <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search repositories..."
                value={repoSearchQuery}
                onChange={(e) => setRepoSearchQuery(e.target.value)}
                className="pl-9"
              />
            </div>
            <div className="max-h-64 overflow-y-auto space-y-2">
              {remoteRepos
                .filter(repo =>
                  repoSearchQuery === "" ||
                  repo.full_name.toLowerCase().includes(repoSearchQuery.toLowerCase()) ||
                  (repo.language && repo.language.toLowerCase().includes(repoSearchQuery.toLowerCase()))
                )
                .map((repo, idx) => (
                <div key={idx} className="flex items-center justify-between p-3 border rounded-lg hover:bg-muted/50">
                  <div>
                    <div className="font-medium">{repo.full_name}</div>
                    <div className="text-xs text-muted-foreground">
                      {repo.language || "Unknown"} • {repo.private ? "Private" : "Public"}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    onClick={() => addRepository(
                      remoteReposProvider || "github",
                      repo.clone_url || (remoteReposProvider === "gitlab"
                        ? `https://gitlab.com/${repo.full_name}`
                        : `https://github.com/${repo.full_name}`),
                      repo.private
                    )}
                    disabled={connectedRepos.some(r => r.full_name === repo.full_name)}
                  >
                    {connectedRepos.some(r => r.full_name === repo.full_name) ? (
                      <CheckCircle className="h-4 w-4" />
                    ) : (
                      <>
                        <Plus className="h-4 w-4 mr-1" /> Add
                      </>
                    )}
                  </Button>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </>
  );
}
