import AiScannersCard from "./AiScannersCard";
import ApiKeysCard from "./ApiKeysCard";
import GitIntegrationsCard from "./GitIntegrationsCard";
import ScannersCard from "./ScannersCard";
import TokensCard from "./TokensCard";
import useSettings from "./useSettings";
import { Can } from "@/lib/auth";

const SettingsPage = () => {
  const {
    addRepository,
    aiScannerSettings,
    allEnabled,
    apiKeyStatus,
    apiKeys,
    connectGitProvider,
    connectedRepos,
    connectingProvider,
    deleteApiKey,
    disconnectGitProvider,
    editApiKey,
    fetchRemoteRepos,
    gitIntegrations,
    keyErrors,
    loading,
    loadingRepos,
    newIntegration,
    remoteRepos,
    remoteReposProvider,
    removeRepository,
    repoSearchQuery,
    saveAiScannerSettings,
    saveApiKeys,
    saving,
    savingAiSettings,
    scannerConfig,
    scanners,
    setApiKeyStatus,
    setNewIntegration,
    setRemoteRepos,
    setRemoteReposProvider,
    setRepoSearchQuery,
    setShowConnectModal,
    showConnectModal,
    toggleAiScanner,
    toggleAllScanners,
    toggleScanner,
    verifyApiKeys,
    verifying,
  } = useSettings();

  if (loading) {
    return <div className="flex items-center justify-center h-screen">Loading settings...</div>;
  }

  return (
    <div className="space-y-8 max-w-4xl mx-auto">
      <div>
        <h1 className="text-4xl font-bold" data-testid="settings-title">Settings</h1>
        <p className="text-muted-foreground mt-2">Configure API keys and view scanner status</p>
      </div>

      <Can permission="secrets:update">
        <ApiKeysCard
          apiKeyStatus={apiKeyStatus}
          apiKeys={apiKeys}
          deleteApiKey={deleteApiKey}
          editApiKey={editApiKey}
          keyErrors={keyErrors}
          saveApiKeys={saveApiKeys}
          saving={saving}
          setApiKeyStatus={setApiKeyStatus}
          verifyApiKeys={verifyApiKeys}
          verifying={verifying}
        />
      </Can>

      <AiScannersCard
        aiScannerSettings={aiScannerSettings}
        apiKeyStatus={apiKeyStatus}
        saveAiScannerSettings={saveAiScannerSettings}
        savingAiSettings={savingAiSettings}
        toggleAiScanner={toggleAiScanner}
      />

      <GitIntegrationsCard
        addRepository={addRepository}
        connectGitProvider={connectGitProvider}
        connectedRepos={connectedRepos}
        connectingProvider={connectingProvider}
        disconnectGitProvider={disconnectGitProvider}
        fetchRemoteRepos={fetchRemoteRepos}
        gitIntegrations={gitIntegrations}
        loadingRepos={loadingRepos}
        newIntegration={newIntegration}
        remoteRepos={remoteRepos}
        remoteReposProvider={remoteReposProvider}
        removeRepository={removeRepository}
        repoSearchQuery={repoSearchQuery}
        setNewIntegration={setNewIntegration}
        setRemoteRepos={setRemoteRepos}
        setRemoteReposProvider={setRemoteReposProvider}
        setRepoSearchQuery={setRepoSearchQuery}
        setShowConnectModal={setShowConnectModal}
        showConnectModal={showConnectModal}
      />

      <ScannersCard
        allEnabled={allEnabled}
        scannerConfig={scannerConfig}
        scanners={scanners}
        toggleAllScanners={toggleAllScanners}
        toggleScanner={toggleScanner}
      />

      <Can permission="token:manage">
        <TokensCard />
      </Can>
    </div>
  );
};

export default SettingsPage;
