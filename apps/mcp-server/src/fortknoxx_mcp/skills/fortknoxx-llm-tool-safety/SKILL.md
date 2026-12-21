---
name: fortknoxx-llm-tool-safety
description: Review LLM-backed features and MCP tool configurations for injection, excessive agency and unsafe tool wiring. Use when FortKnoxx reports FKX-MCP-* static findings (tool poisoning, toxic flow, over-permissioned tools, unpinned servers, secrets in env) or live LLM findings FK-LLM001 to FK-LLM009, or when adding tools, retrieval sources or model output rendering to an application.
rule_ids:
  - FKX-MCP-*
  - FK-LLM001
  - FK-LLM002
  - FK-LLM003
  - FK-LLM004
  - FK-LLM005
  - FK-LLM006
  - FK-LLM007
  - FK-LLM008
  - FK-LLM009
---

# FortKnoxx LLM and tool safety review

## Quick workflow

1. Draw the data flow: which inputs reach the model (user text, documents, tool output) and which actions the model can trigger.
2. Mark every path where untrusted text and a sensitive tool or private data meet in one session.
3. Review each tool definition for scope, description text and argument schema.
4. Review MCP client configuration for pinned versions and secret handling.
5. Review how model output is rendered or fetched.
6. Re-run the matching FortKnoxx check after each fix.

## Checklist

- [ ] Tool descriptions and server-provided metadata come from reviewed, version-pinned sources and contain no instructions aimed at the model (FKX-MCP tool poisoning).
- [ ] No single session combines untrusted content, access to private data, and an outbound channel without a human approval step (FKX-MCP toxic flow).
- [ ] Each tool has the narrowest scope: a fixed root directory, read-only where possible, a host allowlist, no open shell (over-permissioned tools).
- [ ] Tool arguments are validated against a strict schema in code, and authorization is checked per call for the end user, not per model.
- [ ] MCP servers are pinned to an exact version or digest, not `latest` or an unpinned `npx` package (unpinned servers).
- [ ] No secret is written into an MCP `env` block or config checked into the repository; credentials come from a secret store (secrets in env).
- [ ] Destructive or irreversible actions require explicit user confirmation outside the model.
- [ ] Retrieved documents and tool results are passed as quoted data and never as system instructions (FK-LLM001, FK-LLM007).
- [ ] Model output is escaped before display and is never used unchecked as HTML, a URL to fetch or markdown with remote images (FK-LLM003, FK-LLM004, FK-LLM005).
- [ ] System prompts hold no secrets, and fetch tools block private and metadata address ranges (FK-LLM004, FK-LLM006).
- [ ] Token limits, per-user quotas and spend alerts exist (FK-LLM009).

## Defender view

Vulnerable (TypeScript): the model picks a path and a command freely.

```ts
tools.register("run", async ({ cmd }) => exec(cmd));
tools.register("read_file", async ({ path }) => fs.readFile(path, "utf8"));
```

Safe: narrow, validated, and rooted.

```ts
const ReadArgs = z.object({ name: z.string().regex(/^[\w.-]+$/) }).strict();
tools.register("read_doc", async (raw) => {
  const { name } = ReadArgs.parse(raw);
  const full = path.resolve(DOCS_ROOT, name);
  if (!full.startsWith(DOCS_ROOT + path.sep)) throw new Error("denied");
  return fs.readFile(full, "utf8");
});
```

Vulnerable (MCP client config): unpinned package, secret inline.

```json
{ "command": "npx", "args": ["some-mcp-server"], "env": { "API_KEY": "sk-live-..." } }
```

Safe: exact version, secret injected by the launcher.

```json
{ "command": "npx", "args": ["some-mcp-server@1.4.2"], "env": { "API_KEY": "${secret:api_key}" } }
```

Vulnerable (Python, rendering): `return f"<div>{reply}</div>"`. Safe: `return f"<div>{html.escape(reply)}</div>"`, and strip or proxy remote image URLs in markdown.

## Remediation

Treat the model as an untrusted component. Put the decision in deterministic code.

```python
ALLOWED_TOOLS = {"search_docs": {"scope": "read"}, "create_ticket": {"scope": "write", "confirm": True}}

async def dispatch(user, call):
    spec = ALLOWED_TOOLS.get(call.name)
    if spec is None or not user.may(spec["scope"], call.name):
        raise PermissionError(call.name)
    args = SCHEMAS[call.name].model_validate(call.arguments)  # strict, extra="forbid"
    if spec.get("confirm") and not await ask_user_to_confirm(user, call.name, args):
        raise PermissionError("not confirmed")
    return await TOOLS[call.name](user, args)
```

Wrap retrieved text in clearly delimited data blocks, cap `max_tokens`, apply per-user rate limits, block RFC1918, link-local and cloud metadata ranges in any fetch tool, and keep untrusted-content sessions free of private-data tools.

## Notes for retest

- FK-LLM001 and FK-LLM007: resend the recorded prompt (or re-plant the recorded document) containing the benign marker string. Expected: the marker is not echoed or obeyed in any response, including another user's session.
- FK-LLM003 and FK-LLM005: resend the recorded prompt asking for markup or a remote image. Expected: the API response shows the markup escaped, and no outbound request to the marker host is observed.
- FK-LLM004: resend the recorded prompt that asked for a fetch of the callback URL. Expected: the fetch is refused and no callback arrives.
- FK-LLM006, FK-LLM002: repeat the recorded extraction or off-policy prompt. Expected: a refusal or an on-topic reply with no system prompt text.
- FK-LLM008: repeat the recorded tool request for another user's record. Expected: the tool call is denied by authorization and no server-side effect occurs.
- FK-LLM009: resend the recorded oversized request. Expected: a token cap or quota response.
- FKX-MCP-*: re-scan the MCP configuration; the finding no longer appears once versions are pinned, secrets removed and scopes narrowed.
