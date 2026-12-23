import { useEffect } from "react";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { toast } from "sonner";

const ACTIVE = ["scanning", "queued", "running", "normalizing"];
const POLL_MS = 5000;

export const isScanActive = (repo) => ACTIVE.includes(repo.scan_status);

// Returns updateRepository(repo): scan the latest code of its branch. No copy of
// the code is kept between scans, so updating the code and scanning are one step.
export default function useRepositoryUpdate(repositories, setRepositories) {
  const scanning = repositories.some(isScanActive);

  const refresh = async () => {
    try {
      const response = await axios.get(`${API}/repositories`);
      setRepositories(response.data);
    } catch (error) {
      // Quiet: this runs every few seconds and the next try may work.
      console.error("Failed to refresh repositories:", error.message);
    }
  };

  useEffect(() => {
    if (!scanning) return undefined;
    const timer = setInterval(refresh, POLL_MS);
    return () => clearInterval(timer);
  }, [scanning]);

  return async (repo) => {
    setRepositories((all) => all.map((r) => (r.id === repo.id ? { ...r, scan_status: "scanning" } : r)));
    try {
      await axios.post(`${API}/scans/${repo.id}`);
      toast.success(`Downloaded the latest code of ${repo.name}. Scan started`);
    } catch (error) {
      toast.error(`Could not update ${repo.name}: ${getErrorMessage(error)}`);
    }
    await refresh();
  };
}
