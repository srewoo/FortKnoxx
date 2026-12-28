// Words for the expected-access screens. The server decides; this file only names what it sent.
export const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

export const AUDIENCES = [
  { id: "unspecified", label: "Not decided" },
  { id: "owner", label: "Only the owner" },
  { id: "tenant", label: "Everyone in the owner's tenant" },
  { id: "signed_in", label: "Any signed-in user, in any tenant" },
  { id: "public", label: "Everyone, signed in or not" },
  { id: "roles", label: "Only these roles" },
];

export const REACH = [
  { id: "none", label: "No" },
  { id: "same_tenant", label: "Yes, in their own tenant" },
  { id: "all_tenants", label: "Yes, in every tenant" },
];

// Order matters: what someone must look at comes first. Unknown kinds are shown as sent.
export const KINDS = [
  { id: "unexpected_access", label: "Unexpected access", help: "Reached, although the declaration says it should be refused." },
  { id: "unexpected_denial", label: "Unexpected refusal", help: "Refused, although the declaration allows it. The declaration may be wrong, or the application is stricter." },
  { id: "not_tested", label: "Not tested", help: "No test decided this. It is not known to be refused." },
  { id: "inconclusive", label: "Could not be decided", help: "A test ran and could not tell either way. It is not known to be refused." },
  { id: "as_declared", label: "As declared", help: "What was seen matches the declaration. Accesses the declaration allows are listed here and not reported." },
  { id: "undeclared", label: "No rule", help: "No rule covers this, so the verdict was inferred from the responses alone." },
];

export const kindLabel = (id) => KINDS.find((kind) => kind.id === id)?.label ?? String(id);

export const LEAD_OUTCOMES = {
  confirmed: "Reached by another user",
  needs_review: "Needs review",
  inconclusive: "Could not be decided",
  not_reproduced: "Tried, not reproduced",
  could_not_test: "Could not be tested",
};

export const leadOutcome = (id) => LEAD_OUTCOMES[id] ?? String(id);

const when = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "an unrecorded time");

/** One sentence on what a scan will apply. A draft alone changes nothing. */
export function stateLine(view) {
  if (!view) return "";
  if (view.active) return `Version ${view.active.number} is applied to live tests, approved ${when(view.active.approved_at)}.`;
  return "No declaration: verdicts are inferred from the responses alone.";
}

export const draftLine = (view) => (view?.draft ? "A draft is waiting. It is not applied until someone approves it." : "");

export const EMPTY_DOCUMENT = { version: 1, tenancy: "single", default_audience: "unspecified", roles: [{ name: "user", inherits: [], any_object: "none" }], rules: [] };

export const newRule = () => ({ method: "GET", path: "", audience: "owner", roles: [], role_overrides: {}, shared_when: null, note: "" });
