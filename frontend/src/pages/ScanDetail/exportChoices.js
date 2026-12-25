import { API } from "@/lib/api";

const id = (value) => encodeURIComponent(value);

/**
 * What a scan can be exported as. `permission` only hides a choice the caller
 * cannot use; the server decides. The server refuses a scan that is still running
 * or has no results, and that refusal is shown as it was sent.
 */
export const EXPORT_CHOICES = [
  {
    id: "sarif",
    label: "SARIF",
    hint: "For GitHub code scanning and editors",
    permission: "report:view",
    url: (scan) => `${API}/scans/detail/${id(scan.id)}/sarif`,
    fileName: (scan) => `fortknoxx-${scan.id}.sarif`,
  },
  {
    id: "vex",
    label: "VEX",
    hint: "Dependency findings with your team's decisions",
    permission: "report:view",
    url: (scan) => `${API}/scans/detail/${id(scan.id)}/vex`,
    fileName: (scan) => `fortknoxx-${scan.id}.openvex.json`,
  },
  {
    id: "html",
    label: "HTML report",
    hint: "Saved as a file",
    permission: "report:view",
    url: (scan) => `${API}/reports/${id(scan.id)}/html`,
    fileName: (scan) => `fortknoxx-report-${scan.id}.html`,
  },
  {
    id: "sbom",
    label: "SBOM (latest for this repository)",
    hint: "CycloneDX; not tied to this scan",
    permission: "report:view",
    needsRepo: true,
    url: (scan) => `${API}/sbom/${id(scan.repo_id)}/cyclonedx`,
    fileName: (scan) => `fortknoxx-sbom-${scan.repo_id}.cdx.json`,
  },
  {
    id: "evidence",
    label: "Evidence pack",
    hint: "ZIP for auditors",
    permission: "report:export",
    needsRepo: true,
    url: () => `${API}/reports/evidence-pack`,
    params: (scan) => ({ repo_id: scan.repo_id, scan_id: scan.id }),
    fileName: (scan) => `fortknoxx-evidence-${scan.repo_id}-${scan.id}.zip`,
  },
];

/** The file choices this caller may see for this scan. */
export function exportChoices(scan, can) {
  if (!scan?.id) return [];
  return EXPORT_CHOICES.filter((choice) => can(choice.permission) && (!choice.needsRepo || Boolean(scan.repo_id)));
}
