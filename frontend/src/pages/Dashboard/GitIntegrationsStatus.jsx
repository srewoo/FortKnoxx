import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { CheckCircle, GitBranch, Github, Link2, Settings } from "lucide-react";

export default function GitIntegrationsStatus({ connectedRepos, gitIntegrations, navigate }) {
  return (
    <>
      {/* Git Integrations Quick Status */}
      {gitIntegrations.length > 0 && (
        <Card className="bg-gradient-to-r from-primary/5 to-primary/10 border-primary/20">
          <CardContent className="py-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-4">
                <div className="flex items-center gap-2">
                  <Link2 className="h-5 w-5 text-primary" />
                  <span className="font-medium">Git Integrations</span>
                </div>
                <div className="flex gap-2">
                  {gitIntegrations.map((integration, idx) => (
                    <Badge key={idx} variant="outline" className="flex items-center gap-1">
                      {integration.provider === "github" ? (
                        <Github className="h-3 w-3" />
                      ) : (
                        <GitBranch className="h-3 w-3" />
                      )}
                      {integration.username || integration.name}
                      {integration.is_connected && (
                        <CheckCircle className="h-3 w-3 text-green-500" />
                      )}
                    </Badge>
                  ))}
                </div>
                {connectedRepos.length > 0 && (
                  <span className="text-sm text-muted-foreground">
                    {connectedRepos.length} repo{connectedRepos.length !== 1 ? 's' : ''} connected
                  </span>
                )}
              </div>
              <Button variant="ghost" size="sm" onClick={() => navigate("/settings")}>
                <Settings className="h-4 w-4 mr-1" />
                Manage
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </>
  );
}
