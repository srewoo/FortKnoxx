// What a live test asks the server to do. Reading checks always run; the rest is chosen.
const READ = { use_saved_identities: true, enable_access_suite: true };
const WRITES = { enable_write_access: true };
const ATTACKS = { enable_nosql: true, enable_jwt_tampering: true };

/**
 * On a production application the body follows the two boxes, which start off:
 * asking for a step the approval does not name is refused by the server.
 * Elsewhere every check runs, as the line beside the button says.
 * The browser is asked for only when its box is ticked: it is experimental and slow.
 */
export function runRequest({ approvalId, isProduction, mayAttack, mayWrite, useBrowser = false, useScripts = false }) {
  const browser = {
    ...(useBrowser ? { enable_browser_crawl: true } : {}),
    ...(useBrowser && useScripts && !isProduction ? { enable_client_xss: true } : {}),
  };
  if (!isProduction) return { ...READ, ...WRITES, ...ATTACKS, ...browser };
  return {
    ...READ,
    ...browser,
    ...(mayWrite ? WRITES : {}),
    ...(mayAttack ? ATTACKS : {}),
    authorization_id: approvalId,
  };
}

// The approval actions a person can grant, each as a plain sentence. Only the first is preselected.
export const APPROVAL_ACTIONS = [
  { id: "dast", label: "Run a live test that only reads" },
  { id: "dast_write", label: "Let the test create, change and delete its own test data" },
  { id: "dast_active", label: "Let the test send attack requests" },
  { id: "pentest", label: "Run an AI agent test" },
  { id: "verify", label: "Re-check single findings against the application" },
];

export const actionLabel = (id) => APPROVAL_ACTIONS.find((action) => action.id === id)?.label ?? id;
