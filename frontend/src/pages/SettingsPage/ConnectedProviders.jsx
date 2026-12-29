import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CheckCircle, GitBranch, Github, RefreshCw, Trash2 } from "lucide-react";

export default function ConnectedProviders({
  disconnectGitProvider,
  fetchRemoteRepos,
  gitIntegrations,
  loadingRepos,
  newIntegration,
  setNewIntegration,
  setShowConnectModal,
}) {
  return (
    <>
      {/* Connected Integrations */}
      <div className="space-y-4">
        <div className="font-semibold text-sm text-muted-foreground">Connected Providers</div>

        {gitIntegrations.length === 0 ? (
          <div className="text-center py-8 text-muted-foreground border-2 border-dashed rounded-lg">
            <Github className="h-12 w-12 mx-auto mb-3 opacity-50" />
            <p>No Git providers connected</p>
            <p className="text-sm">Connect GitHub or GitLab to scan your repositories</p>
          </div>
        ) : (
          <div className="space-y-3">
            {gitIntegrations.map((integration, idx) => (
              <div key={idx} className="flex items-center justify-between p-4 border rounded-lg">
                <div className="flex items-center gap-3">
                  <div className="h-10 w-10 rounded-full bg-primary/10 flex items-center justify-center">
                    {integration.provider === "github" ? (
                      <Github className="h-5 w-5" />
                    ) : (
                      <GitBranch className="h-5 w-5" />
                    )}
                  </div>
                  <div>
                    <div className="font-medium">{integration.name}</div>
                    <div className="text-sm text-muted-foreground flex items-center gap-2">
                      <span className="capitalize">{integration.provider}</span>
                      {integration.username && (
                        <>
                          <span>•</span>
                          <span>@{integration.username}</span>
                        </>
                      )}
                      {integration.is_connected && (
                        <Badge variant="outline" className="text-green-600 border-green-600">
                          <CheckCircle className="h-3 w-3 mr-1" />
                          Connected
                        </Badge>
                      )}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => fetchRemoteRepos(integration.provider)}
                  >
                    <RefreshCw className={`h-4 w-4 mr-1 ${loadingRepos ? 'animate-spin' : ''}`} />
                    Repos
                  </Button>
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => disconnectGitProvider(integration.provider, integration.name)}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Connect New Provider Buttons */}
        <div className="flex flex-wrap gap-3">
          <Button
            variant="outline"
            onClick={() => {
              setNewIntegration({ ...newIntegration, provider: "github", name: "My GitHub" });
              setShowConnectModal(true);
            }}
            disabled={gitIntegrations.some(i => i.provider === "github")}
          >
            <Github className="h-4 w-4 mr-2" />
            Connect GitHub
          </Button>
          <Button
            variant="outline"
            onClick={() => {
              setNewIntegration({ ...newIntegration, provider: "gitlab", name: "My GitLab" });
              setShowConnectModal(true);
            }}
            disabled={gitIntegrations.some(i => i.provider === "gitlab")}
          >
            <GitBranch className="h-4 w-4 mr-2" />
            Connect GitLab
          </Button>
        </div>
      </div>
    </>
  );
}
