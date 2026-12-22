import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { GitBranch, Github } from "lucide-react";

export default function ConnectModal({
  connectGitProvider,
  connectingProvider,
  newIntegration,
  setNewIntegration,
  setShowConnectModal,
  showConnectModal,
}) {
  return (
    <>
      {/* Connect Modal */}
      {showConnectModal && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
          <Card className="w-full max-w-md">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                {newIntegration.provider === "github" ? <Github className="h-5 w-5" /> : <GitBranch className="h-5 w-5" />}
                Connect {newIntegration.provider === "github" ? "GitHub" : "GitLab"}
              </CardTitle>
              <CardDescription>
                Enter your personal access token to connect
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="int-name">Integration Name</Label>
                <Input
                  id="int-name"
                  placeholder="My GitHub Account"
                  value={newIntegration.name}
                  onChange={(e) => setNewIntegration({ ...newIntegration, name: e.target.value })}
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="int-token">Personal Access Token</Label>
                <Input
                  id="int-token"
                  type="password"
                  placeholder={newIntegration.provider === "github" ? "ghp_..." : "glpat-..."}
                  value={newIntegration.access_token}
                  onChange={(e) => setNewIntegration({ ...newIntegration, access_token: e.target.value })}
                />
                <p className="text-xs text-muted-foreground">
                  {newIntegration.provider === "github" ? (
                    <>Generate at <a href="https://github.com/settings/tokens" target="_blank" rel="noopener noreferrer" className="text-primary underline">GitHub Settings → Tokens</a></>
                  ) : (
                    <>Generate at <a href="https://gitlab.com/-/profile/personal_access_tokens" target="_blank" rel="noopener noreferrer" className="text-primary underline">GitLab Settings → Access Tokens</a></>
                  )}
                </p>
              </div>

              {newIntegration.provider === "gitlab" && (
                <div className="space-y-2">
                  <Label htmlFor="int-url">GitLab URL (optional, for self-hosted)</Label>
                  <Input
                    id="int-url"
                    placeholder="https://gitlab.company.com"
                    value={newIntegration.base_url}
                    onChange={(e) => setNewIntegration({ ...newIntegration, base_url: e.target.value })}
                  />
                </div>
              )}

              <div className="flex gap-3 pt-4">
                <Button variant="outline" className="flex-1" onClick={() => setShowConnectModal(false)}>
                  Cancel
                </Button>
                <Button
                  className="flex-1"
                  onClick={connectGitProvider}
                  disabled={connectingProvider}
                >
                  {connectingProvider ? "Connecting..." : "Connect"}
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </>
  );
}
