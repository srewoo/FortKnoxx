// Which family a scan belongs to. Only `code` scans have health and quality numbers.
const LIVE = ["dast", "api_schemathesis", "recon_nuclei"];

export function scanKind(scan) {
  const type = scan?.scan_type;
  if (type === null || type === undefined || type === "") return "code";
  if (type === "pull_request") return "pull_request";
  if (LIVE.includes(type)) return "live";
  if (type === "pentest") return "agent";
  if (type === "image") return "image";
  return "other";
}

const NAMES = { code: "Scan", pull_request: "Pull request scan", live: "Live test", agent: "Agent test", image: "Image scan", other: "Scan" };

export const scanKindName = (scan) => NAMES[scanKind(scan)];

/** Health scores and code-quality numbers exist only for scans of the code itself. */
export const hasHealthCards = (scan) => ["code", "pull_request"].includes(scanKind(scan));
