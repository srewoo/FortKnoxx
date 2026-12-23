import { useEffect, useState } from "react";
import { API } from "@/lib/api";
import axios from "axios";
import { PROVIDER_MODELS } from "./constants";

// The custom LLM endpoint, if one is set up. If the selected provider has no
// key (never set, or removed since), switch to one that works.
export default function useExtraProviders(selectedProvider, setSelectedProvider) {
  const [providers, setProviders] = useState([]);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const response = await axios.get(`${API}/ai/providers`);
        if (!active) return;
        const found = response.data.data || [];
        setProviders(found);
        const usable = response.data.available || [];
        if (usable.length > 0 && !usable.includes(selectedProvider)) setSelectedProvider(usable[0]);
        else if (!PROVIDER_MODELS[selectedProvider] && found.length === 0) setSelectedProvider("anthropic");
      } catch (error) {
        console.error("Failed to load LLM providers:", error.message);
      }
    };
    load();
    return () => {
      active = false;
    };
    // Load once per opened finding.
  }, []);

  return providers;
}
