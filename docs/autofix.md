# Autofix — Unified-diff Fixes for Findings

## Why a new endpoint

The legacy `/api/ai-fix` returns markdown advice. Useful for humans, but not
for automation. `/api/autofix` returns a unified diff together with the record
of what was checked about it.

## Endpoint

```
POST /api/autofix
{
  "vulnerability_id": "<finding id>",
  "provider": "anthropic",                          // optional
  "model": null                                     // optional
}
```

Response:

```json
{
  "fingerprint": "a3c30ba4285abd45",
  "file_hash": "9f7c01e2",
  "diff": "--- a/app.py\n+++ b/app.py\n@@ ...",
  "applies_cleanly": true,
  "cached": false,
  "provider": "anthropic",
  "model": null,
  "error": null,
  "safety_warnings": [],
  "verification": {
    "verified": true,
    "status": "verified",          // verified | failed | not_checked
    "reason": "Bandit no longer reports it on the patched file",
    "scanner": "Bandit",
    "steps": {
      "applies":      {"status": "passed", "reason": "..."},
      "finding_gone": {"status": "passed", "reason": "..."},
      "tests_passed": {"status": "not_checked", "reason": "..."}
    },
    "checked_at": "2026-12-24T12:00:00+00:00"
  }
}
```

## Cost model

* **One LLM call per `(fingerprint, file_hash)` pair.** A second request
  for the same finding on an unchanged file is served from MongoDB
  (`autofix_cache` collection) at zero LLM cost.
* **Failed diffs are not cached.** A diff that does not apply, or that
  verification judges `failed`, is asked again next time.
* **`FORTKNOXX_AUTOFIX_LLM`** overrides the provider (`openai`, `anthropic`, `gemini`, `custom`).
  For a local model, set it up as the custom endpoint in Settings. `ollama` is not a provider
  name the orchestrator accepts.

## Verification

A diff that applies is only a proposal. It is `verified` when it applies and the
scanner that reported the finding no longer reports it on the patched file. The
record is returned and stored on the finding as `fix_verification`; verifying
does not change the finding's triage status.

* The scanner runs again on a copy that holds only the finding's file (Checkov:
  also the Terraform files beside it), so the repository's scanner settings are
  not in play. It must report the finding before the patch, or nothing is proven.
  Muting comments are switched off in that copy, and checks Checkov skips still
  count as reported.
* It fails when the finding is still there (including when the reported line was
  only rewritten and another instance removed), the file no longer parses, the
  patch adds a comment that silences the scanner, or a new finding appears.
* Re-runnable scanners: Semgrep, Bandit, ESLint, Gitleaks and Checkov. Findings
  from anything else are `not_checked`.
* `not_checked` also covers every case where the scanner did not read the file:
  ESLint or Bandit cannot parse it (ESLint has no TypeScript parser, so adding
  type annotations lands here), it is over Semgrep's 1 MB limit, Checkov no
  longer evaluates the resource it reported (renaming or re-namespacing it
  included), or the scanner could not run.
* A file type that cannot be parse-checked is `not_checked` too. Checked: Python,
  JavaScript, TypeScript, Java, Go, JSON, YAML, Terraform and Dockerfiles without
  heredocs.
* `tests_passed` is always `not_checked`: FortKnoxx has no sandbox for running a
  repository's own code.

## Prompt design

* Temperature 0 → identical findings produce identical prompts and (on
  providers with prompt-side caching) identical billable tokens.
* Excerpt window is ±20 lines around the finding line, with line
  numbers, so the LLM can produce stable hunk headers.
* The system prompt forbids markdown fences and free-form prose; we
  still strip fences defensively because LLMs sometimes ignore.

## Tests

```bash
cd backend && venv/bin/python -m pytest tests/test_autofix.py tests/test_fix_verification*.py -q
```

## In the dashboard

`frontend/src/components/fix/` shows the result inside an opened finding that has
a file path (`ProposedFix.jsx`, under the older free-text "Advice (not checked)").

- The button names the provider the code is sent to; nothing is asked until it is pressed.
- The headline repeats `verification`: for `verified` it reads "<scanner> no longer
  reports this on the patched file. Tests were not run." It never says fixed or safe.
  `failed` and `not_checked` show that word and `reason`; a missing record reads
  "Not verified."; a result with `error` reads "Rejected"; an unknown word is printed
  as received.
- Every entry of `steps` is listed with its own status and reason.
- `safety_warnings` are listed above the patch.
- The patch is plain text in one `<pre>` (first 2,000 lines), with Copy and
  Download `.patch`. There is no "apply": FortKnoxx does not write to the repository.

## Opening a pull request (experimental, ADR-034)

For a `verified` patch the response also carries `patch_hash` and `base_commit`.
An admin or security lead can then open a draft pull request (GitHub) or merge
request (GitLab) with exactly that patch.

1. Set `FORTKNOXX_EXPERIMENTAL=fix_pull_requests` on the backend.
2. Switch it on for the repository, on its pull requests tab.
3. Give the repository's Git token write access. GitHub: Contents and Pull
   requests write. GitLab: `api` scope and the Developer role.

It writes one new branch, never to an existing one, and merges nothing. No tests
of the repository are run.
