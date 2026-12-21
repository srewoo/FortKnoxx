# FortKnoxx MCP Server

Exposes FortKnoxx capabilities to engineers' IDEs via the
**Model Context Protocol** so an agent like Cursor or Claude Code can
trigger scans, fetch findings, and propose fixes inline.

See `docs/adr/ADR-002-migration-plan.md#phase-11`.

## Status

- **Scaffold** — Phase 11 of the F500 migration. Tools and resources
  are stubbed; wire-level transport works; integration with the API
  is via HTTP using a per-engineer Personal Access Token (PAT).
- Not yet deployed. Local stdio transport works today; SSE/HTTP
  ships in a follow-up alongside the K8s manifest.

## Tools exposed

| Tool                        | Purpose                                                |
| --------------------------- | ------------------------------------------------------ |
| `fortknoxx.scan_repo`       | Trigger a full scan against a repo URL or local path   |
| `fortknoxx.scan_diff`       | Scan only the staged or HEAD diff                      |
| `fortknoxx.get_findings`    | List findings for a scan, filterable by severity etc.  |
| `fortknoxx.get_finding_detail` | Full detail for one finding                          |
| `fortknoxx.suggest_fix`     | LLM-backed remediation patch proposal                  |
| `fortknoxx.suppress_finding`| Mark false-positive (audit-logged)                     |
| `fortknoxx.policy_check`    | "Would this PR pass our security gate?"                |

## Resources exposed

| Resource URI                                  | What it returns                  |
| --------------------------------------------- | -------------------------------- |
| `fortknoxx://repos/{id}/latest-scan`          | Latest scan summary              |
| `fortknoxx://compliance/{framework}`          | Tenant posture for that framework |
| `fortknoxx://policies/active`                 | Currently-enforced security gates |

## Run locally (stdio)

```bash
cd apps/mcp-server
pip install -e .
export FORTKNOXX_API_BASE=http://localhost:8000
export FORTKNOXX_PAT=<your-pat>
fortknoxx-mcp
```

Then point your IDE's MCP config at the `fortknoxx-mcp` binary.

## Auth model

Per ADR-002, deployment is behind the company VPN. Each engineer has
a Personal Access Token (PAT) issued by the FortKnoxx admin UI; the
PAT carries the engineer's RBAC role and tenant id. The MCP server is
**stateless** — every request authenticates against the FortKnoxx API
with the PAT it was started with.

PATs are stored in the IDE's secret store (Cursor / Claude Code both
provide one). Rotation procedure is documented in
`docs/runbooks/mcp-pat-rotation.md` (TODO).

## Defensive skills

Four review skills ship inside the package (`src/fortknoxx_mcp/skills/<name>/SKILL.md`):
`fortknoxx-authz-review`, `fortknoxx-jwt-review`, `fortknoxx-ci-workflow-review` and
`fortknoxx-llm-tool-safety`. Each has `name`, `description` and `rule_ids` frontmatter, then the
sections Quick workflow, Checklist, Defender view, Remediation and Notes for retest. They are
written from the defender's side: code patterns and pass/fail checks, not attack walkthroughs.

| Surface | Name | Purpose |
| ------- | ---- | ------- |
| Resource | `fortknoxx://skills/{name}` | Skill markdown (one resource per skill) |
| Tool | `fortknoxx.get_skill` | Return a skill by name |
| Tool | `fortknoxx.skills_for_rule` | Skill names for a rule ID; prefix match, `FKX-GHA-*` style wildcards allowed |

`tests/test_skills.py` lints every skill folder in CI: folder name equals `name`, description is
present and at most 1024 characters, `rule_ids` is a non-empty list, all required sections appear
in order and none is empty.

The skill template shape (workflow, checklist, defender view, remediation) was inspired by
[SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) (MIT). The content here is original.
