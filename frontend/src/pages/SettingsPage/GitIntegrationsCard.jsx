import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Link2 } from "lucide-react";
import ConnectModal from "./ConnectModal";
import ConnectedProviders from "./ConnectedProviders";
import ConnectedRepositories from "./ConnectedRepositories";
import RemoteRepositories from "./RemoteRepositories";

export default function GitIntegrationsCard({
  addRepository,
  connectGitProvider,
  connectedRepos,
  connectingProvider,
  disconnectGitProvider,
  fetchRemoteRepos,
  gitIntegrations,
  loadingRepos,
  newIntegration,
  remoteRepos,
  remoteReposProvider,
  removeRepository,
  repoSearchQuery,
  setNewIntegration,
  setRemoteRepos,
  setRemoteReposProvider,
  setRepoSearchQuery,
  setShowConnectModal,
  showConnectModal,
}) {
  return (
    <>
      {/* Git Integrations Section */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Link2 className="h-5 w-5" />
            Git Integrations
          </CardTitle>
          <CardDescription>
            Connect GitHub or GitLab to scan repositories directly from your account
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <ConnectedProviders
            disconnectGitProvider={disconnectGitProvider}
            fetchRemoteRepos={fetchRemoteRepos}
            gitIntegrations={gitIntegrations}
            loadingRepos={loadingRepos}
            newIntegration={newIntegration}
            setNewIntegration={setNewIntegration}
            setShowConnectModal={setShowConnectModal}
          />

          <ConnectModal
            connectGitProvider={connectGitProvider}
            connectingProvider={connectingProvider}
            newIntegration={newIntegration}
            setNewIntegration={setNewIntegration}
            setShowConnectModal={setShowConnectModal}
            showConnectModal={showConnectModal}
          />

          <Separator />

          <ConnectedRepositories connectedRepos={connectedRepos} removeRepository={removeRepository} />

          <RemoteRepositories
            addRepository={addRepository}
            connectedRepos={connectedRepos}
            remoteRepos={remoteRepos}
            remoteReposProvider={remoteReposProvider}
            repoSearchQuery={repoSearchQuery}
            setRemoteRepos={setRemoteRepos}
            setRemoteReposProvider={setRemoteReposProvider}
            setRepoSearchQuery={setRepoSearchQuery}
          />
        </CardContent>
      </Card>
    </>
  );
}
