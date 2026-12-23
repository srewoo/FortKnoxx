import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { useState } from "react";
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

  // Field name -> error text, or null once that saved key was verified.
  const [keyErrors, setKeyErrors] = useState({});
  const [verifying, setVerifying] = useState(false);

  const editApiKey = (name, value) => {
    setApiKeys((prev) => ({ ...prev, [name]: value }));
    setKeyErrors(({ [name]: _cleared, ...rest }) => rest);
  };

  const verifyApiKeys = async () => {
    setVerifying(true);
    try {
      const response = await axios.post(`${API}/settings/api-keys/verify`);
      // Only the keys this card shows; an old GitHub token may still be stored.
      const results = Object.fromEntries(
        Object.entries(response.data.results || {}).filter(([name]) => name in apiKeys)
      );
      setKeyErrors(results);
      const failed = Object.values(results).filter(Boolean).length;
      if (failed) toast.error(`${failed} saved ${failed === 1 ? "key" : "keys"} failed the check`);
      else toast.success("All checked keys work");
    } catch (error) {
      toast.error(`Failed to check keys: ${getErrorMessage(error)}`);
    } finally {
      setVerifying(false);
    }
  };

  const saveApiKeys = async () => {
    setSaving(true);
    try {
      const keysToUpdate = {};
      if (apiKeys.openai_api_key) keysToUpdate.openai_api_key = apiKeys.openai_api_key;
      if (apiKeys.anthropic_api_key) keysToUpdate.anthropic_api_key = apiKeys.anthropic_api_key;
      if (apiKeys.gemini_api_key) keysToUpdate.gemini_api_key = apiKeys.gemini_api_key;
      if (apiKeys.snyk_token) keysToUpdate.snyk_token = apiKeys.snyk_token;

      setKeyErrors({});
      await axios.post(`${API}/settings/api-keys`, keysToUpdate);

      toast.success("API keys saved successfully!");
      setApiKeys({
        openai_api_key: "",
        anthropic_api_key: "",
        gemini_api_key: "",
        snyk_token: ""
      });
      fetchSettings();
    } catch (error) {
      console.error("Failed to save API keys:", error.message);
      setKeyErrors(error.response?.data?.detail?.errors || {});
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
      setKeyErrors(({ [keyName]: _cleared, ...rest }) => rest);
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
    editApiKey,
    keyErrors,
    saveAiScannerSettings,
    saveApiKeys,
    toggleAiScanner,
    verifyApiKeys,
    verifying,
  };
}
