import { useEffect, useRef, useState } from "react";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { toast } from "sonner";

const URL = `${API}/settings/custom-llm`;
const NOT_SAVED = { configured: false, base_url: "", model: "", key_hint: "" };

export default function useCustomLlm(onSavedChange) {
  const [saved, setSaved] = useState(NOT_SAVED);
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [model, setModel] = useState("");
  const [models, setModels] = useState(null); // null = not loaded
  const [status, setStatus] = useState("idle"); // idle | loading | saving
  const [error, setError] = useState("");
  const lastFetched = useRef("");
  const request = useRef(0);

  // The server fills in the saved key when none is sent for the saved URL.
  const credentials = (url, key) => (key.trim() ? { base_url: url, api_key: key.trim() } : { base_url: url });

  const reset = () => {
    request.current += 1; // drop any answer still on its way
    lastFetched.current = "";
    setModels(null);
    setError("");
    setStatus("idle");
  };

  const fetchModels = async (url, key, { force = false, savedUrl = saved.base_url } = {}) => {
    const target = url.trim();
    if (!target || (!key.trim() && target !== savedUrl)) return;
    const signature = `${target}\n${key.trim()}`;
    if (!force && signature === lastFetched.current) return;
    lastFetched.current = signature;
    request.current += 1;
    const current = request.current;
    setStatus("loading");
    setError("");
    setModels(null);
    try {
      const response = await axios.post(`${URL}/models`, credentials(target, key));
      if (current === request.current) setModels(response.data.data || []);
    } catch (err) {
      if (current === request.current) setError(getErrorMessage(err));
    } finally {
      if (current === request.current) setStatus("idle");
    }
  };

  useEffect(() => {
    const load = async () => {
      try {
        const { data } = await axios.get(URL);
        if (!data.configured) return;
        setSaved(data);
        setBaseUrl(data.base_url);
        setModel(data.model);
        await fetchModels(data.base_url, "", { savedUrl: data.base_url });
      } catch (err) {
        setError(getErrorMessage(err));
      }
    };
    load();
  }, []);

  const editUrl = (value) => {
    reset();
    setModel("");
    setBaseUrl(value);
  };
  const editKey = (value) => {
    reset();
    setApiKey(value);
  };

  const chooseModel = (name) => {
    setError("");
    setModel(name);
  };

  // Needs a model, a key (typed, or saved for this URL) and something that changed.
  const sameUrl = saved.configured && baseUrl.trim() === saved.base_url;
  const typedKey = Boolean(apiKey.trim());
  const canSave =
    status === "idle" &&
    Boolean(baseUrl.trim() && model) &&
    (sameUrl ? typedKey || model !== saved.model : typedKey);

  const save = async () => {
    setStatus("saving");
    setError("");
    try {
      const { data } = await axios.put(URL, { ...credentials(baseUrl.trim(), apiKey), model });
      lastFetched.current = `${data.base_url}\n`;
      setSaved(data);
      setBaseUrl(data.base_url);
      setApiKey("");
      onSavedChange(true);
      toast.success(`${model} works and is saved`);
    } catch (err) {
      setError(`${model} was not saved. ${getErrorMessage(err)}`);
    } finally {
      setStatus("idle");
    }
  };

  const remove = async () => {
    if (!window.confirm("Remove this LLM API? Its URL and key will be deleted.")) return;
    try {
      await axios.delete(URL);
      reset();
      setSaved(NOT_SAVED);
      setModel("");
      setBaseUrl("");
      setApiKey("");
      onSavedChange(false);
      toast.success("LLM API removed");
    } catch (err) {
      toast.error(`Failed to remove the LLM API: ${getErrorMessage(err)}`);
    }
  };

  return {
    apiKey,
    baseUrl,
    canSave,
    chooseModel,
    editKey,
    editUrl,
    error,
    fetchModels,
    model,
    models,
    remove,
    save,
    saved,
    status,
  };
}
