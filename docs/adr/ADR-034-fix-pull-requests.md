# ADR-034: Pull requests with a proposed fix

- **Status:** Proposed
- **Date:** 2026-12-28
- **Deciders:** product owner
- **Tags:** backend, security, integrations

## Context

FortKnoxx proposes a patch and checks it by running the reporting scanner again
(`docs/autofix.md`). A person then has to copy the patch into the repository by
hand. Opening the pull request for them means FortKnoxx writes to the
customer's repository, which it has not done before.

## Constraints

- A person decides, each time. Nothing is written by a scan or an agent.
- The patch is model output and the finding text comes from scanned code.
- The only check available is the scanner. No tests of the repository are run.

## Options considered

- **A. Do nothing.** Copy and download only. No write access needed.
- **B. Write through the hosts' Git data APIs** (blobs, trees, commits, refs).
  No clone, but two different commit protocols, and the commit cannot be tested
  against a real Git repository.
- **C. Commit in a fresh checkout, push a new branch with Git, open the request
  with the REST API.** Reuses the clone code and its token handling.

## Decision

Option C.

| Rule | How it is held |
|---|---|
| Explicit click by a person | `POST /api/findings/{id}/pull-request`, permission `fix:open_pr` (admin, security lead). Agent tokens are denied the `fix:` prefix; agent, service and runner tokens and a server with sign-in off are refused |
| Off by default | `FORTKNOXX_EXPERIMENTAL=fix_pull_requests` and a per-repository switch (`fix:configure`) |
| Exactly the verified patch shown | `POST /api/autofix` keeps a verified diff with its commit and SHA-256; the browser sends only the hash |
| New branch only | `fortknoxx/proposed-<hash>`; pushed with an empty lease (`--force-with-lease=<ref>:`), which Git accepts only if the ref does not exist |
| Current code | Branched from the head of the repository's branch; if that moved, the patch is verified again or refused |
| One file | The staged change must be one modified regular file with an unchanged mode: the finding's. CI, code owner, hook, `.git*` and `.fortknoxx` paths are refused |
| Untrusted text | Title and commit message use fixed lists; finding text is quoted in one code block with mentions, references and closing words broken; no model prose |
| Twice is once | Same head, patch and message give the same commit; an existing request for the branch is returned |
| Audit | `fix_pr.requested` is written before any host call (no audit, no write), then `opened`, `refused` or `failed` |

The request is a draft where the host allows one. Nothing is merged and no
branch is deleted.

## Reversibility

Two-way door: switch it off. Branches and requests already opened stay on the
host and are deleted there.

## Consequences

- The Git token needs more than the checks do. GitHub: Contents and Pull
  requests write. GitLab: `api` scope and the Developer role.
- Anyone who can see the repository can read the finding's title and file in
  the request. For a public repository that discloses the weakness.
- Not run against github.com or a GitLab server: the tests use a local bare
  repository and an HTTP server shaped after the published API references.

## What it does not do

- It does not know which other files run in CI (a GitLab `include:` of any YAML
  file, a script a workflow calls). Those are ordinary files to it.
- It does not notice that a request was closed: asking again returns that one.
- Refusals made by sign-in and role checks before the handler are not audited,
  as for every other route.
