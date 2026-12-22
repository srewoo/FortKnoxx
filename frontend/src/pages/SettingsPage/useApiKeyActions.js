import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { toast } from "sonner";

export default function useApiKeyActions(s) {
  const {
    aiScannerSettings,
    apiKeys,
    fetchSettings,
    setAiScannerSettings,
    setApiKeys,
    setSaving,
    setSavingAiSettings,
  } = s;

  const saveApiKeys = async () => {
    setSaving(true);
    try {
      const keysToUpdate = {};
      if (apiKeys.openai_api_key) keysToUpdate.openai_api_key = apiKeys.openai_api_key;
      if (apiKeys.anthropic_api_key) keysToUpdate.anthropic_api_key = apiKeys.anthropic_api_key;
      if (apiKeys.gemini_api_key) keysToUpdate.gemini_api_key = apiKeys.gemini_api_key;
      if (apiKeys.github_token) keysToUpdate.github_token = apiKeys.github_token;
      if (apiKeys.snyk_token) keysToUpdate.snyk_token = apiKeys.snyk_token;

      if (Object.keys(keysToUpdate).length === 0) {
        toast.error("Please enter at least one API key or token");
        return;
      }

      await axios.post(`${API}/settings/api-keys`, keysToUpdate);

      toast.success("API keys saved successfully!");
      setApiKeys({
        openai_api_key: "",
        anthropic_api_key: "",
        gemini_api_key: "",
        github_token: "",
        snyk_token: ""
      });
      fetchSettings();
    } catch (error) {
      console.error("Failed to save API keys:", error);
      toast.error(`Failed to save API keys: ${getErrorMessage(error)}`);
    } finally {
      setSaving(false);
    }
  };

  const deleteApiKey = async (keyName) => {
    if (!window.confirm(`Are you sure you want to delete this ${keyName.replace('_', ' ')}?`)) {
      return;
    }
    try {
      // Send empty string to delete the key
      const deletePayload = {};
      deletePayload[keyName] = "";
      await axios.post(`${API}/settings/api-keys`, deletePayload);

      toast.success(`${keyName.replace('_', ' ')} deleted!`);
      fetchSettings();
    } catch (error) {
      console.error("Failed to delete API key:", error);
      toast.error(`Failed to delete API key: ${getErrorMessage(error)}`);
    }
  };

  const saveAiScannerSettings = async () => {
    setSavingAiSettings(true);
    try {
      await axios.post(`${API}/settings/ai-scanners`, aiScannerSettings);
      toast.success("AI scanner settings saved successfully!");
      fetchSettings();
    } catch (error) {
      console.error("Failed to save AI scanner settings:", error);
      toast.error(`Failed to save AI scanner settings: ${getErrorMessage(error)}`);
    } finally {
      setSavingAiSettings(false);
    }
  };

  const toggleAiScanner = (scannerKey) => {
    setAiScannerSettings(prev => ({
      ...prev,
      [scannerKey]: !prev[scannerKey]
    }));
  };
  return {
    deleteApiKey,
    saveAiScannerSettings,
    saveApiKeys,
    toggleAiScanner,
  };
}
