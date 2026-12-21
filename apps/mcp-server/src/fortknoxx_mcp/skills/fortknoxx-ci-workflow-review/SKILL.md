---
name: fortknoxx-ci-workflow-review
description: Review CI/CD pipeline definitions for GitHub Actions, GitLab CI and Jenkins. Use when FortKnoxx reports FKX-GHA-001 to FKX-GHA-005, FKX-GLC-002, FKX-GLC-003, FKX-JNK-001, FKX-JNK-002 or FKX-CI-001, or when adding or changing a workflow that handles pull requests from forks, uses secrets, consumes artifacts, or runs third-party actions.
rule_ids:
  - FKX-GHA-001
  - FKX-GHA-002
  - FKX-GHA-003
  - FKX-GHA-004
  - FKX-GHA-005
  - FKX-GLC-002
  - FKX-GLC-003
  - FKX-JNK-001
  - FKX-JNK-002
  - FKX-CI-001
---

# FortKnoxx CI workflow review

## Quick workflow

1. Open each pipeline file and note its triggers. Pull-request and merge-request triggers from forks are the sensitive ones.
2. For each trigger, list the secrets and write permissions the job can reach.
3. Find every place text controlled by a contributor (PR title, branch name, commit message, artifact content) reaches a shell or a checkout.
4. Check every third-party action or image reference for a pinned version.
5. Search the repository for committed tokens in pipeline files.
6. Re-run FortKnoxx and confirm the rule no longer fires.

## Checklist

- [ ] FKX-GHA-001: no `${{ github.event.* }}` or other contributor-controlled expression is written inside a `run:` script; values pass through `env:` and are used as shell variables.
- [ ] FKX-GHA-002: a `pull_request_target` workflow never checks out or builds the pull request head with secrets available.
- [ ] FKX-GHA-003: a `workflow_run` workflow treats downloaded artifacts as untrusted data and never executes or sources them.
- [ ] FKX-GHA-004: every `uses:` reference outside your own organisation is pinned to a full commit SHA.
- [ ] FKX-GHA-005: `permissions:` is set at the top of the workflow to the minimum (`contents: read`), and widened per job only when needed; no `write-all`.
- [ ] FKX-GLC-002: no secret literal appears in `.gitlab-ci.yml`; values come from masked, protected CI/CD variables.
- [ ] FKX-GLC-003: merge-request pipelines do not print environment or variables, and protected variables are not exposed to unprotected branches.
- [ ] FKX-JNK-001: Jenkins `sh` steps do not interpolate credentials with Groovy double-quoted strings; they use single quotes so the shell reads the variable.
- [ ] FKX-JNK-002: pull-request-controlled variables (branch name, title) are quoted and validated before use in `sh`.
- [ ] FKX-CI-001: no runner registration or CI token is committed; any that was committed is revoked.

## Defender view

Vulnerable (GitHub Actions, FKX-GHA-001): the title is pasted into the script text.

```yaml
- run: echo "Building ${{ github.event.pull_request.title }}"
```

Safe: the value arrives as an environment variable.

```yaml
- env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: echo "Building $PR_TITLE"
```

Vulnerable (FKX-GHA-002): privileged trigger plus untrusted code.

```yaml
on: pull_request_target
steps:
  - uses: actions/checkout@v4
    with: { ref: ${{ github.event.pull_request.head.sha }} }
  - run: npm test
```

Safe: run untrusted code under `pull_request` (no secrets), and use a separate privileged workflow only for labelling or commenting, without checking out the head.

Vulnerable (Jenkins, FKX-JNK-001):

```groovy
sh "curl -H 'Authorization: ${TOKEN}' https://api.example.com"
```

Safe:

```groovy
withCredentials([string(credentialsId: 'api-token', variable: 'TOKEN')]) {
  sh 'curl -H "Authorization: $TOKEN" https://api.example.com'
}
```

## Remediation

```yaml
permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-40-char-commit-sha>  # v4.x
      - env:
          BRANCH: ${{ github.head_ref }}
        run: ./ci/build.sh "$BRANCH"
```

For GitLab, move literals to Settings, CI/CD, Variables with "Masked" and "Protected" set, and reference them as `$NAME`. Remove debug steps that run `env` or `printenv`. For any token that was ever committed, revoke and reissue it first, then delete it from the file; deleting alone does not remove it from history. For `workflow_run`, validate artifact names and contents against a schema and never pass them to a shell.

## Notes for retest

- GHA-001: re-scan the workflow; no expression from `github.event.*` remains inside any `run:` block. Functional check: open a test PR whose title contains shell metacharacters (a plain `;` and backticks are enough) and confirm the log prints the title literally.
- GHA-002 and GHA-003: re-scan; confirm no checkout of the head ref under a privileged trigger and no execution of downloaded artifact content.
- GHA-004: every `uses:` line ends in a 40-character SHA. GHA-005: the workflow's token permissions, as shown in the run log header, list only read scopes.
- GLC-002, JNK-001, CI-001: re-scan the repository and its history; the literal no longer appears in the working tree, and the old credential is confirmed revoked at its provider.
- GLC-003 and JNK-002: run a merge-request pipeline from a fork-style branch and confirm the log contains no variable values.
