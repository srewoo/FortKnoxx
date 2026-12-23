const DEFAULT_HOSTS = { github: "github.com", gitlab: "gitlab.com" };
const SSH_URL = /^[\w.-]+@([\w.-]+):/;

const cleanHost = (host) => host.toLowerCase().replace(/^www\./, "");

/** Host of an https or git@host:path URL, or null while the URL is incomplete. */
export function gitHost(url) {
  const text = (url || "").trim();
  const ssh = text.match(SSH_URL);
  if (ssh) return cleanHost(ssh[1]);
  try {
    return cleanHost(new URL(text).hostname) || null;
  } catch {
    return null;
  }
}

/** True once the URL names a repository (owner/name), not just a host. */
export function isRepositoryUrl(url) {
  return Boolean(gitHost(url)) && /[/:][^/:]+\/[^/]+$/.test(url.trim().replace(/^\w+:\/\/[^/]*/, "").replace(/\/$/, ""));
}

/** The saved Git connection for this URL's host. The backend applies the same rule. */
export function connectionForUrl(connections, url) {
  const host = gitHost(url);
  if (!host) return null;
  return (
    connections.find(
      (c) => c.is_connected && (c.base_url ? gitHost(c.base_url) : DEFAULT_HOSTS[c.provider]) === host
    ) || null
  );
}
