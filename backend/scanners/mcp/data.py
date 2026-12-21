"""Data tables for MCP static analysis (F13). Edit tables here, not the check code.

Attribution: the fail-closed tool-control list and the poisoning phrase ideas are
adapted from Claude-Red (MIT); the source/sink/private-data model follows the
published "composition" method (see improvedVersion.md Appendix A.2).
"""

from __future__ import annotations

# Typosquat reference list: well-known MCP packages. A package whose name is NOT in
# this list but is within a small edit distance of an entry is reported (FKX-MCP-005).
KNOWN_MCP_PACKAGES: frozenset[str] = frozenset(
    {
        *(
            f"@modelcontextprotocol/server-{n}"
            for n in (
                "filesystem", "github", "gitlab", "git", "postgres", "sqlite", "slack", "memory",
                "puppeteer", "brave-search", "google-maps", "everything", "fetch",
                "sequential-thinking", "gdrive", "redis", "sentry", "time", "everart",
                "aws-kb-retrieval",
            )
        ),
        "@modelcontextprotocol/inspector",
        "mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite",
        "mcp-remote", "firecrawl-mcp", "tavily-mcp", "figma-developer-mcp",
        "@playwright/mcp", "@upstash/context7-mcp", "@notionhq/notion-mcp-server",
        "@supabase/mcp-server-supabase", "@azure/mcp", "@stripe/mcp",
        "@executeautomation/playwright-mcp-server",
    }
)

# Role table: (regex over "name command args url", roles, label). First-class data;
# a server may match several rows and takes the union of roles.
# roles: source = ingests untrusted content, sink = can execute / write / send out,
# private = reaches private data.
_B = r"(?<![a-z0-9])"
_E = r"(?![a-z0-9])"
SERVER_ROLE_TABLE: tuple[tuple[str, frozenset[str], str], ...] = (
    (rf"{_B}(?:server-)?filesystem{_E}|{_B}fs{_E}", frozenset({"private", "sink"}), "filesystem"),
    (rf"{_B}(?:shell|terminal|desktop-commander|server-commands|bash|ssh|exec|commander){_E}",
     frozenset({"sink"}), "shell/exec"),
    (rf"{_B}(?:fetch|puppeteer|playwright|browser|firecrawl|brave-search|tavily|web-search|scrape)",
     frozenset({"source"}), "web/browser"),
    (rf"{_B}(?:gmail|email|imap|outlook|smtp|mail){_E}", frozenset({"source", "private", "sink"}), "email"),
    (rf"{_B}(?:slack|discord|telegram|whatsapp|teams){_E}", frozenset({"source", "private", "sink"}), "chat"),
    (rf"{_B}(?:github|gitlab){_E}", frozenset({"source", "private"}), "code host issues/PRs"),
    (rf"{_B}(?:jira|linear|zendesk|intercom|sentry){_E}", frozenset({"source", "private"}), "tickets"),
    (rf"{_B}(?:sqlite|mysql|mongodb|mongo|supabase){_E}", frozenset({"private", "sink"}), "write-capable database"),
    (rf"{_B}(?:postgres|postgresql|redis){_E}", frozenset({"private"}), "database"),
    (rf"{_B}(?:gdrive|google-drive|notion|confluence|onedrive|dropbox|s3){_E}", frozenset({"private"}), "drive/docs"),
    (rf"{_B}(?:webhook|http-request|curl|postman|requests){_E}", frozenset({"sink"}), "outbound HTTP"),
    (rf"{_B}(?:sendgrid|twilio|mailgun|resend){_E}", frozenset({"sink"}), "outbound messaging"),
)

# Role table for tool NAMES found in server source (full-token match on the tool name).
TOOL_ROLE_TABLE: tuple[tuple[str, frozenset[str]], ...] = (
    (r"(?:fetch|browse|scrape|web_search|search_web|get_url|read_email|get_emails?|get_messages?|list_issues|get_issues?)\w*",
     frozenset({"source"})),
    (r"(?:exec|execute|run_(?:command|shell|script|code)|shell|write_file|edit_file|create_file|delete_file"
     r"|send_(?:email|message)|post_\w+|http_request|upload\w*)\w*", frozenset({"sink"})),
    (r"(?:read_file|read_secret|get_secret|get_credentials?|read_env|query\w*|list_(?:files|directory)|read_email)\w*",
     frozenset({"private"})),
)

# Filesystem roots that make a filesystem server over-broad.
BROAD_ROOTS = frozenset({"/", "~", "$home", "${home}", "%userprofile%", "~/", "/users", "/home", "c:", "c:\\", "c:/"})
EXEC_LAUNCHERS = frozenset({"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"})
RISKY_FLAG_RE = r"^--(?:no-sandbox|disable-sandbox|unsafe\w*|dangerously-[\w-]+|yolo|allow-[\w-]+|disable-security|insecure)$"
HIGH_RISK_FLAG_RE = r"^--(?:no-sandbox|disable-sandbox|unsafe\w*|dangerously-[\w-]+|yolo|disable-security)$"

SECRET_KEY_RE = r"(?i)(token|secret|passw(?:or)?d|passwd|api[_-]?key|apikey|private[_-]?key|credential|authorization|bearer)"  # noqa: S105 - regex, not a secret
SECRET_VALUE_RE = r"(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})"  # noqa: S105 - regex, not a secret
PLACEHOLDER_RE = r"^\s*(?:\$\{[^}]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|<[^>]*>|\{\{[^}]*\}\}|\$\([^)]*\))\s*$"

# Source extensions scanned for MCP server tool definitions / LLM tool use.
SOURCE_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".mjs", ".cjs"})
SKIP_DIRS = frozenset({".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".tox", "site-packages"})
