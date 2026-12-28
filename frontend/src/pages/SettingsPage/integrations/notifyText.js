// Words and request shapes for notification destinations (ADR-031). The server owns
// every rule; an unknown kind, event or code is printed as it was received.

export const KINDS = [
  { id: "slack", label: "Slack", secret: "Incoming webhook URL", help: "The whole URL is the secret. It is on hooks.slack.com." },
  { id: "teams", label: "Microsoft Teams", secret: "Workflow webhook URL", help: "The whole URL is the secret." },
  { id: "email", label: "E-mail", secret: "SMTP password", help: "Only needed when a user name is given." },
  { id: "webhook", label: "Webhook", secret: "Signing secret", help: "Each message is signed with it." },
  { id: "jira", label: "Jira", secret: "API token", help: "An API token (Cloud) or a personal access token (Data Center)." },
];
export const kindOf = (id) => KINDS.find((kind) => kind.id === id) ?? { id, label: id, secret: "Secret", help: "" };

const EVENTS = {
  "gate.failed": "The release gate failed",
  "finding.new_high": "A new finding at or above the chosen severity",
  "scan.incomplete": "A scan did not run to its end",
  "risk.expiring": "An accepted risk is about to expire",
  "dismissal.review_requested": "A dismissal is waiting for a second person",
  "dismissal.decided": "A dismissal was approved or rejected",
  "approval.granted": "An approval for live tests was granted",
  "approval.revoked": "An approval for live tests was revoked",
};
export const eventLabel = (name) => EVENTS[name] ?? name;
/** Jira opens issues for new findings only; the server refuses any other event on a Jira rule. */
export const eventsFor = (kind, available = []) => (kind === "jira" ? available.filter((e) => e === "finding.new_high") : available);

export const SEVERITIES = ["critical", "high", "medium", "low"];
export const DETAILS = [
  { id: "counts", label: "Counts only" },
  { id: "titles", label: "Titles and locations" },
  { id: "full", label: "Titles and descriptions of code findings (Jira only)", jiraOnly: true },
];

export const emptyRule = () => ({ repo_id: "", events: [], min_severity: "high", include_pull_requests: false, detail: "titles", project_key: "", issue_type: "Task" });

export function emptyDraft(kind = "slack") {
  return { id: null, name: "", kind, enabled: true, secret: "", rules: [emptyRule()],
    url: "", host: "", port: "587", security: "starttls", username: "", from_addr: "", to: "",
    flavour: "cloud", api_base: "", browse_url: "", email: "" };
}

/** A stored destination as a form. The secret is never part of it: the server does not send one. */
export function draftOf(destination) {
  const config = destination.config ?? {};
  return {
    ...emptyDraft(destination.kind),
    ...Object.fromEntries(Object.entries(config).filter(([, value]) => typeof value === "string")),
    id: destination.id, name: destination.name, enabled: destination.enabled,
    port: config.port ? String(config.port) : "587",
    to: (config.to ?? []).join(", "),
    rules: (destination.rules ?? []).map((rule) => ({
      ...emptyRule(), ...rule, repo_id: rule.repo_id ?? "", detail: rule.detail ?? "titles",
      project_key: rule.jira?.project_key ?? "", issue_type: rule.jira?.issue_type ?? "Task", jira: rule.jira ?? null,
    })),
  };
}

const text = (value) => (value ?? "").trim();
const orNull = (value) => text(value) || null;

function configOf(draft) {
  if (draft.kind === "webhook") return { url: text(draft.url) };
  if (draft.kind === "email") {
    return { host: text(draft.host), port: Number(draft.port), security: draft.security, username: orNull(draft.username),
      from_addr: text(draft.from_addr), to: draft.to.split(/[,\s]+/).map(text).filter(Boolean) };
  }
  if (draft.kind === "jira") {
    return { flavour: draft.flavour, api_base: text(draft.api_base), browse_url: text(draft.browse_url), email: orNull(draft.email) };
  }
  return {}; // Slack and Teams: the webhook URL is the secret
}

function ruleOf(rule, kind) {
  const sent = { repo_id: rule.repo_id || null, events: rule.events, min_severity: rule.min_severity,
    include_pull_requests: rule.include_pull_requests, detail: rule.detail };
  if (kind !== "jira" || !rule.events.length) return sent;
  // Keep what the form does not edit (labels, extra fields, the per-scan limit).
  return { ...sent, jira: { ...(rule.jira ?? {}), project_key: text(rule.project_key).toUpperCase(), issue_type: text(rule.issue_type) || "Task" } };
}

/** What a save sends. A blank secret is left out, so the stored one is kept. */
export function requestOf(draft) {
  const body = { name: text(draft.name), kind: draft.kind, enabled: draft.enabled, config: configOf(draft),
    rules: draft.rules.map((rule) => ruleOf(rule, draft.kind)) };
  return text(draft.secret) ? { ...body, secret: text(draft.secret) } : body;
}

/** The answer of "Send test", in the server's own words. */
export function probeText(answer) {
  const status = answer.http_status ? `, HTTP ${answer.http_status}` : "";
  const problems = (answer.problems ?? []).length ? ` Problems: ${answer.problems.join("; ")}` : "";
  return `${answer.ok ? "Accepted" : "Not accepted"} (code: ${answer.code}${status}).${problems}`;
}

export const when = (value) => (value ? new Date(value).toLocaleString() : "never");
