// Words for image scans (ADR-032). Codes the page does not know are printed as received.

const FAILURES = {
  tool_missing: "Trivy is not installed on this server",
  registry_unreachable: "The registry could not be reached",
  auth_needed: "The registry asked for a login; only public images are scanned",
  not_found: "The registry has no image with this name and tag",
  too_large: "The image is larger than this server allows",
  database_unavailable: "Trivy could not load its vulnerability database",
  timed_out: "The image was not read in time",
  bad_report: "Trivy ended without a readable report",
  digest_mismatch: "The registry served another digest than the one asked for",
  tool_error: "The scan stopped with an error",
};
export const failureText = (code) => FAILURES[code] ?? code;

/** `sha256:1234567890ab…`: enough to compare by eye; the full value is in the title. */
export const shortDigest = (digest) => (typeof digest === "string" && digest.length > 24 ? `${digest.slice(0, 19)}…` : digest);

export const ORIGINS = [
  { id: "all", label: "All packages" },
  { id: "system", label: "System packages" },
  { id: "application", label: "Application packages" },
  { id: "unknown", label: "Unknown" },
];
const ORIGIN_WORDS = { system: "system package", application: "application package", unknown: "origin unknown" };
export const originText = (origin) => ORIGIN_WORDS[origin] ?? origin ?? ORIGIN_WORDS.unknown;

const RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const rank = (severity) => RANK[severity] ?? 4;

/** Findings of an image scan, one group per package and installed version, worst first. */
export function byPackage(findings, origin = "all") {
  const groups = new Map();
  for (const finding of findings ?? []) {
    const from = finding.package_origin ?? "unknown";
    if (origin !== "all" && from !== origin) continue;
    const key = `${finding.package ?? ""}@${finding.installed_version ?? ""}|${from}`;
    const group = groups.get(key) ?? { key, package: finding.package ?? "not recorded", installed: finding.installed_version ?? "not recorded",
      origin: from, where: finding.file_path, fixed: new Set(), findings: [] };
    if (finding.fixed_version) group.fixed.add(finding.fixed_version);
    group.findings.push(finding);
    groups.set(key, group);
  }
  return [...groups.values()]
    .map((group) => ({ ...group, fixed: [...group.fixed], findings: group.findings.sort((a, b) => rank(a.severity) - rank(b.severity)),
      worst: Math.min(...group.findings.map((f) => rank(f.severity))) }))
    .sort((a, b) => a.worst - b.worst || b.findings.length - a.findings.length || a.package.localeCompare(b.package));
}
