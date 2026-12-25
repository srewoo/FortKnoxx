import { API } from "@/lib/api";
import useResource from "@/lib/useResource";

/** The release gate exactly as the server computed it. `scanId` null loads nothing. */
export default function useGate(scanId) {
  return useResource(scanId ? `${API}/scans/detail/${encodeURIComponent(scanId)}/gate` : null);
}
