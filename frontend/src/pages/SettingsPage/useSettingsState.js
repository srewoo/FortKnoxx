import { useEffect, useState } from "react";
import { API } from "@/lib/api";
import axios from "axios";
import { toast } from "sonner";

export default function useSettingsState() {
  const [apiKeys, setApiKeys] = useState({
    openai_api_key: "",
    anthropic_api_key: "",
    gemini_api_key: "",
    github_token: "",
    snyk_token: ""
  });
  const [apiKeyStatus, setApiKeyStatus] = useState({});
  const [aiScannerSettings, setAiScannerSettings] = useState({
    enable_business_logic_scanner: true,
    enable_llm_security_scanner: true,
    enable_auth_scanner: true
  });
  const [scanners, setScanners] = useState({});
  const [scannerConfig, setScannerConfig] = useState(() => {
    const saved = localStorage.getItem("scannerConfig");
    return saved ? JSON.parse(saved) : {};
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [savingAiSettings, setSavingAiSettings] = useState(false);

  // Git Integrations State
  const [gitIntegrations, setGitIntegrations] = useState([]);
  const [showConnectModal, setShowConnectModal] = useState(false);
  const [connectingProvider, setConnectingProvider] = useState(null);
  const [newIntegration, setNewIntegration] = useState({
    provider: "github",
    name: "",
    access_token: "",
    base_url: ""
  });
  const [connectedRepos, setConnectedRepos] = useState([]);
  const [remoteRepos, setRemoteRepos] = useState([]);
  const [remoteReposProvider, setRemoteReposProvider] = useState(null);
  const [loadingRepos, setLoadingRepos] = useState(false);
  const [repoSearchQuery, setRepoSearchQuery] = useState("");

  useEffect(() => {
    fetchSettings();
  }, []);

  useEffect(() => {
    localStorage.setItem("scannerConfig", JSON.stringify(scannerConfig));
  }, [scannerConfig]);

  const fetchSettings = async () => {
    try {
      const [settingsRes, scannersRes, aiScannersRes, integrationsRes, reposRes] = await Promise.all([
        axios.get(`${API}/settings`),
        axios.get(`${API}/settings/scanners`),
        axios.get(`${API}/settings/ai-scanners`).catch(() => ({ data: {
          enable_business_logic_scanner: true,
          enable_llm_security_scanner: true,
          enable_auth_scanner: false
        }})),
        axios.get(`${API}/integrations/git`).catch(() => ({ data: { integrations: [] } })),
        axios.get(`${API}/repositories`).catch(() => ({ data: { repositories: [] } }))
      ]);
      setApiKeyStatus(settingsRes.data.llm_api_keys || {});
      setAiScannerSettings(aiScannersRes.data);
      setScanners(scannersRes.data);
      setGitIntegrations(integrationsRes.data.integrations || []);
      setConnectedRepos(reposRes.data.repositories || []);

      // Load scanner enabled/disabled state from backend scanner_settings.
      // Backend stores keys as "enable_semgrep"; UI uses bare "semgrep".
      // Strip the "enable_" prefix when reading, add it back when writing.
      const backendScannerSettings = settingsRes.data.scanner_settings || {};

      const initialConfig = {};
      Object.keys(scannersRes.data).forEach(key => {
        const backendKey = `enable_${key}`;
        if (backendScannerSettings[backendKey] !== undefined) {
          initialConfig[key] = backendScannerSettings[backendKey];
        } else {
          initialConfig[key] = true;
        }
      });
      setScannerConfig(initialConfig);
    } catch (error) {
      console.error("Failed to fetch settings:", error);
      toast.error("Failed to load settings");
    } finally {
      setLoading(false);
    }
  };

  return {
    aiScannerSettings,
    apiKeyStatus,
    apiKeys,
    connectedRepos,
    connectingProvider,
    fetchSettings,
    gitIntegrations,
    loading,
    loadingRepos,
    newIntegration,
    remoteRepos,
    remoteReposProvider,
    repoSearchQuery,
    saving,
    savingAiSettings,
    scannerConfig,
    scanners,
    setAiScannerSettings,
    setApiKeyStatus,
    setApiKeys,
    setConnectedRepos,
    setConnectingProvider,
    setGitIntegrations,
    setLoading,
    setLoadingRepos,
    setNewIntegration,
    setRemoteRepos,
    setRemoteReposProvider,
    setRepoSearchQuery,
    setSaving,
    setSavingAiSettings,
    setScannerConfig,
    setScanners,
    setShowConnectModal,
    showConnectModal,
  };
}
