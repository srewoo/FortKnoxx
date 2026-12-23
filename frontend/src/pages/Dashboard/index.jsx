import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { configuredLlmProviders } from "@/lib/llmProviders";
import axios from "axios";
import { toast } from "sonner";
import AiSetupPrompts from "./AiSetupPrompts";
import AiStatusCards from "./AiStatusCards";
import GitIntegrationsStatus from "./GitIntegrationsStatus";
import QuickSetupBanner from "./QuickSetupBanner";
import RepositoriesHeader from "./RepositoriesHeader";
import RepositoryList from "./RepositoryList";
import useRepositoryUpdate from "./useRepositoryUpdate";

const Dashboard = () => {
  const [repositories, setRepositories] = useState([]);
  const [loading, setLoading] = useState(true);
  const [gitIntegrations, setGitIntegrations] = useState([]);
  const [connectedRepos, setConnectedRepos] = useState([]);
  const [aiStatus, setAiStatus] = useState({ configured: false, providers: [] });
  const [viewMode, setViewMode] = useState(() => {
    return localStorage.getItem("repoViewMode") || "grid";
  });
  const navigate = useNavigate();

  useEffect(() => {
    localStorage.setItem("repoViewMode", viewMode);
  }, [viewMode]);

  useEffect(() => {
    fetchRepositories();
    fetchGitIntegrations();
    fetchAiStatus();
  }, []);

  const fetchRepositories = async () => {
    try {
      const response = await axios.get(`${API}/repositories`);
      setRepositories(response.data);
    } catch (error) {
      console.error("Failed to fetch repositories:", error);
      toast.error(`Failed to fetch repositories: ${getErrorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const fetchGitIntegrations = async () => {
    try {
      const [integrationsRes, reposRes] = await Promise.all([
        axios.get(`${API}/integrations/git`).catch(() => ({ data: { integrations: [] } })),
        axios.get(`${API}/repositories`).catch(() => ({ data: { repositories: [] } }))
      ]);
      setGitIntegrations(integrationsRes.data.integrations || []);
      setConnectedRepos(reposRes.data.repositories || []);
    } catch (error) {
      console.error("Failed to fetch git integrations:", error);
    }
  };

  const fetchAiStatus = async () => {
    try {
      const response = await axios.get(`${API}/settings`);
      const keys = response.data.llm_api_keys || {};
      const scannerSettings = response.data.ai_scanner_settings || {};

      const providers = configuredLlmProviders(keys);

      // AI Analysis is configured if ANY AI scanner is enabled (they work without API keys)
      const aiScannersEnabled =
        scannerSettings.enable_business_logic_scanner !== false ||
        scannerSettings.enable_llm_security_scanner !== false ||
        scannerSettings.enable_auth_scanner !== false;

      setAiStatus({
        configured: aiScannersEnabled,
        providers,
        scannerSettings,
        hasApiKeys: providers.length > 0,
        snykConfigured: !!keys.snyk_token
      });
    } catch (error) {
      console.error("Failed to fetch AI status:", error);
    }
  };

  const getSeverityColor = (status) => {
    switch (status) {
      case "completed": return "bg-emerald-500";
      case "scanning":
      case "queued":
      case "running":
      case "normalizing": return "bg-blue-500";
      // Some scanners failed or were missing: results are incomplete, not clean.
      case "partial": return "bg-amber-500";
      case "failed":
      case "timed_out": return "bg-red-500";
      default: return "bg-gray-500";
    }
  };

  const updateRepository = useRepositoryUpdate(repositories, setRepositories);

  const deleteRepository = async (e, repoId, repoName) => {
    e.stopPropagation();
    if (!window.confirm(`Are you sure you want to delete repository "${repoName}"? This will also delete all associated scans and vulnerabilities.`)) {
      return;
    }
    try {
      await axios.delete(`${API}/repositories/${repoId}`);
      toast.success(`Repository "${repoName}" deleted successfully!`);
      fetchRepositories();
    } catch (error) {
      console.error("Failed to delete repository:", error);
      toast.error(`Failed to delete repository: ${getErrorMessage(error)}`);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-4xl font-bold" data-testid="dashboard-title">Security Dashboard</h1>
          <p className="text-muted-foreground mt-2">Monitor and manage repository security scans</p>
        </div>
      </div>

      <GitIntegrationsStatus
        connectedRepos={connectedRepos}
        gitIntegrations={gitIntegrations}
        navigate={navigate}
      />

      <QuickSetupBanner
        gitIntegrations={gitIntegrations}
        loading={loading}
        navigate={navigate}
        repositories={repositories}
      />

      <AiStatusCards aiStatus={aiStatus} />

      <AiSetupPrompts aiStatus={aiStatus} navigate={navigate} />

      <RepositoriesHeader
        loading={loading}
        repositories={repositories}
        setViewMode={setViewMode}
        viewMode={viewMode}
      />

      <RepositoryList
        deleteRepository={deleteRepository}
        getSeverityColor={getSeverityColor}
        loading={loading}
        navigate={navigate}
        repositories={repositories}
        updateRepository={updateRepository}
        viewMode={viewMode}
      />
    </div>
  );
};

export default Dashboard;
