import AiScannersCard from "./AiScannersCard";
import ApiKeysCard from "./ApiKeysCard";
import DefectDojoCard from "./DefectDojoCard";
import GitIntegrationsCard from "./GitIntegrationsCard";
import NotificationsCard from "./integrations/NotificationsCard";
import ScannersCard from "./ScannersCard";
import TokensCard from "./TokensCard";
import UsersCard from "./UsersCard";
import { Can } from "@/lib/auth";

// `s` is everything useSettings() returns; each card picks the props it declared.
function Scanning({ s }) {
  return (
    <>
      <Can permission="secrets:update">
        <ApiKeysCard
          apiKeyStatus={s.apiKeyStatus}
          apiKeys={s.apiKeys}
          deleteApiKey={s.deleteApiKey}
          editApiKey={s.editApiKey}
          keyErrors={s.keyErrors}
          saveApiKeys={s.saveApiKeys}
          saving={s.saving}
          setApiKeyStatus={s.setApiKeyStatus}
          verifyApiKeys={s.verifyApiKeys}
          verifying={s.verifying}
        />
      </Can>
      <AiScannersCard
        aiScannerSettings={s.aiScannerSettings}
        apiKeyStatus={s.apiKeyStatus}
        saveAiScannerSettings={s.saveAiScannerSettings}
        savingAiSettings={s.savingAiSettings}
        toggleAiScanner={s.toggleAiScanner}
      />
      <ScannersCard
        allEnabled={s.allEnabled}
        scannerConfig={s.scannerConfig}
        scanners={s.scanners}
        toggleAllScanners={s.toggleAllScanners}
        toggleScanner={s.toggleScanner}
      />
    </>
  );
}

function Connections({ s }) {
  return (
    <>
    <GitIntegrationsCard
      addRepository={s.addRepository}
      connectGitProvider={s.connectGitProvider}
      connectedRepos={s.connectedRepos}
      connectingProvider={s.connectingProvider}
      disconnectGitProvider={s.disconnectGitProvider}
      fetchRemoteRepos={s.fetchRemoteRepos}
      gitIntegrations={s.gitIntegrations}
      loadingRepos={s.loadingRepos}
      newIntegration={s.newIntegration}
      remoteRepos={s.remoteRepos}
      remoteReposProvider={s.remoteReposProvider}
      removeRepository={s.removeRepository}
      repoSearchQuery={s.repoSearchQuery}
      setNewIntegration={s.setNewIntegration}
      setRemoteRepos={s.setRemoteRepos}
      setRemoteReposProvider={s.setRemoteReposProvider}
      setRepoSearchQuery={s.setRepoSearchQuery}
      setShowConnectModal={s.setShowConnectModal}
      showConnectModal={s.showConnectModal}
    />
    <Can permission="settings:view">
      <DefectDojoCard />
    </Can>
    <Can permission="settings:view">
      <NotificationsCard />
    </Can>
    </>
  );
}

function Access() {
  return <TokensCard />;
}

/**
 * The parts of Settings. A new part adds its component and one entry here:
 *   { id, label, Component, permission? }
 * `/settings` shows every part the caller may see; `/settings/<id>` shows one.
 */
export const SECTIONS = [
  { id: "scanning", label: "Scanning", Component: Scanning },
  { id: "connections", label: "Connections", Component: Connections },
  { id: "access", label: "Access", Component: Access, permission: "token:manage" },
  { id: "users", label: "Users", Component: UsersCard, permission: "user:list" },
];

export const sectionsFor = (can, sections = SECTIONS) => sections.filter((s) => !s.permission || can(s.permission));
