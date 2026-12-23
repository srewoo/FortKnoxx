import { useEffect, useState } from "react";
import axios from "axios";
import { API } from "@/lib/api";

/** Git connections saved in Settings. `null` while loading. */
export default function useGitConnections() {
  const [connections, setConnections] = useState(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      let found = [];
      try {
        const res = await axios.get(`${API}/integrations/git`);
        found = (res.data.integrations || []).filter((c) => c.is_connected);
      } catch (error) {
        // The page still works: it asks for a token instead.
        console.error("Failed to load Git connections:", error);
      }
      if (active) setConnections(found);
    };
    load();
    return () => { active = false; };
  }, []);

  return connections;
}
