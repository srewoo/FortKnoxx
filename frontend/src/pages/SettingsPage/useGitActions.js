import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { toast } from "sonner";

export default function useGitActions(s) {
  const {
    fetchSettings,
    newIntegration,
    setConnectingProvider,
    setLoadingRepos,
    setNewIntegration,
    setRemoteRepos,
    setRemoteReposProvider,
    setShowConnectModal,
  } = s;

  const connectGitProvider = async () => {
    if (!newIntegration.name || !newIntegration.access_token) {
      toast.error("Please provide a name and access token");
      return;
    }

    setConnectingProvider(newIntegration.provider);
    try {
      await axios.post(`${API}/integrations/git/connect`, {
        provider: newIntegration.provider,
        name: newIntegration.name,
        access_token: newIntegration.access_token,
        base_url: newIntegration.base_url || null
      });
      toast.success(`Connected to ${newIntegration.provider}!`);
      setShowConnectModal(false);
      setNewIntegration({ provider: "github", name: "", access_token: "", base_url: "" });
      fetchSettings();
    } catch (error) {
      toast.error(getErrorMessage(error) || "Failed to connect");
    } finally {
      setConnectingProvider(null);
    }
  };

  const disconnectGitProvider = async (provider, name) => {
    if (!window.confirm(`Disconnect ${provider}? This will remove all associated repositories.`)) return;

    try {
      await axios.delete(`${API}/integrations/git/${provider}?name=${encodeURIComponent(name)}`);
      toast.success(`Disconnected from ${provider}`);
      fetchSettings();
    } catch (error) {
      toast.error(getErrorMessage(error) || "Failed to disconnect");
    }
  };

  const fetchRemoteRepos = async (provider) => {
    setLoadingRepos(true);
    try {
      const res = await axios.get(`${API}/integrations/git/${provider}/repositories`);
      setRemoteRepos(res.data.repositories || []);
      setRemoteReposProvider(provider);
    } catch (error) {
      toast.error("Failed to fetch repositories");
    } finally {
      setLoadingRepos(false);
    }
  };

  const addRepository = async (provider, repoUrl, isPrivate = false) => {
    try {
      await axios.post(`${API}/repositories`, {
        provider,
        repo_url: repoUrl,
        auto_scan: false,
        is_public: !isPrivate
      });
      toast.success("Repository added!");
      fetchSettings();
    } catch (error) {
      toast.error(getErrorMessage(error) || "Failed to add repository");
    }
  };

  const removeRepository = async (repoId) => {
    if (!window.confirm("Remove this repository?")) return;

    try {
      await axios.delete(`${API}/repositories/${repoId}`);
      toast.success("Repository removed");
      fetchSettings();
    } catch (error) {
      toast.error("Failed to remove repository");
    }
  };
  return {
    addRepository,
    connectGitProvider,
    disconnectGitProvider,
    fetchRemoteRepos,
    removeRepository,
  };
}
