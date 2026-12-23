import axios from "axios";
import { API } from "@/lib/api";

const optional = async (url) => {
  try {
    return (await axios.get(url)).data || [];
  } catch (error) {
    console.error("Failed to load", url, error);
    return null;
  }
};

/**
 * Everything the scan page shows. Throws if the scan or its vulnerabilities
 * can't be loaded; `missing` names the other lists that couldn't be.
 */
export default async function loadScan(scanId) {
  const [scan, vulnerabilities, quality, compliance] = await Promise.all([
    axios.get(`${API}/scans/detail/${scanId}`),
    axios.get(`${API}/vulnerabilities/${scanId}`),
    optional(`${API}/quality/${scanId}`),
    optional(`${API}/compliance/${scanId}`),
  ]);
  return {
    scan: scan.data,
    vulnerabilities: vulnerabilities.data,
    quality: quality || [],
    compliance: compliance || [],
    missing: [quality ? null : "quality issues", compliance ? null : "compliance issues"].filter(Boolean),
  };
}
