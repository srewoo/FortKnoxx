# ADR-019: One launcher isolates every scanner process

- **Status:** Proposed
- **Date:** 2026-12-25
- **Deciders:** maintainers
- **Tags:** backend, security, deployment

## Context

A scanned repository is attacker-controlled input. About fifty wrapper modules
each started their tool with their own `subprocess` call:

- Several tools read configuration from the repository and some of it names code
  to run. An audit ran the repository's Python through the default-on SQLFluff
  and Checkov wrappers during a normal full scan.
- The child had a filtered environment but the worker's user, HOME and
  filesystem.
- A timeout killed only the direct child. A cancel killed nothing, and the tool
  went on working on a deleted checkout.

## Constraints

- Self-hosted, one team, Docker Compose or a bare install on Linux or macOS.
- The backend must not hold the Docker socket (ADR-012).
- Tool databases that are expensive to build must survive between scans.
- macOS has no bubblewrap, and many container runtimes refuse user namespaces.

## Options considered

### Option A: one launcher, with an optional bubblewrap sandbox

`backend/utils/scanner_proc.py` is the only way to start a tool that reads
scanned code. About 1 engineering week.
Pro: one place to get it right, no new service, works everywhere at the
`env_only` level. Con: the strong level depends on the host.

### Option B: a container per scanner, started by the scanner broker

Pro: a strong, uniform boundary. Con: needs the broker and Docker for every
scan, an image per tool, checkout volumes shared with the broker, and nothing on
a bare install. 4 to 6 engineering weeks.

### Option C: gVisor or nsjail around each tool

Pro: gVisor also narrows the kernel surface; nsjail adds resource limits and
seccomp. Con: gVisor needs a runtime the operator installs and configures;
nsjail has the same user-namespace requirement as bubblewrap and is packaged
less widely. 2 to 3 engineering weeks.

### Option D: a separate low-privilege scan worker (own user, no secrets)

Pro: contains code execution even without namespaces. Con: a second process
type and a queue contract for results; the worker still needs the checkout and
somewhere to write. 3 to 4 engineering weeks.

### Option E: do nothing

Every new wrapper decides for itself; code from a repository runs with whatever
the worker can reach.

## Trade-offs

| Dimension               | A        | B        | C         | D        | E    |
| ----------------------- | -------- | -------- | --------- | -------- | ---- |
| Contains hostile code   | on Linux | yes      | on Linux  | partly   | no   |
| Works on a bare install | yes      | no       | if set up | if set up | yes  |
| New moving parts        | none     | images   | runtime   | worker   | none |
| Effort                  | small    | large    | medium    | medium   | none |

## Reversibility

Two-way door. The launcher is internal: replacing how it starts a process
(Option B, C or D) changes no wrapper.

## Decision

Option A. It does not rule out D, which is the next step for hosts that cannot
run the sandbox.

## What the launcher guarantees

At every level:

- An allow-listed environment (`utils/scanner_env.py`) without server secrets.
- A private HOME and XDG directories per scan and tool, outside the checkout,
  removed when the scan ends. The worker account's dotfiles, tool plugins and
  logins are not looked up there. One exception: a tool installed with
  `pip install --user` gets `PYTHONUSERBASE`, or it could not import itself.
- Caches named explicitly: the operator's variable, else the directory the tool
  already filled for this account, else `FORTKNOXX_SCANNER_CACHE_DIR`
  (default: `$FORTKNOXX_STATE_DIR/cache`, else `~/.cache/fortknoxx/scanners`).
- A process group per tool. A tool's timeout, a scanner's timeout, the total scan
  timeout and a cancel end the whole group (TERM, 2 seconds, KILL), and so does
  the normal end of the tool. TERM is sent at once and the wait happens off the
  event loop.
- A live scan stopped by a cancel or its time budget is recorded as `cancelled`
  or `timed_out` and keeps the findings of the stages that finished. The output
  of the tool that was interrupted is lost.

With the sandbox (`FORTKNOXX_SCANNER_SANDBOX=auto|bwrap|off`, default `auto`):

- Mounted: system and tool directories read-only, the checkout read-only unless
  the caller declares `repo_writable`, a private `/tmp` and HOME, the tool's own
  caches, and the report paths the caller names. Nothing else: not the
  application, its state directory, token files or environment files. A cache
  setting or link that points at one of these is refused, as is a writable cache
  that holds a directory on `PATH`.
- Go tools get the module and build caches only; `GOPATH` is private. npm gets
  `_cacache` only, not the programs `npx` keeps beside it. Nuclei templates are
  read-only unless they are in the worker-owned cache.
- Its own process namespace, so the worker's `/proc` is not visible.
- No network for launches that declare `needs_network=False`.

`auto` uses the sandbox when bubblewrap is installed and its self-test passes,
and otherwise runs at the `env_only` level with one warning. `bwrap` starts no
tool without it. Each scanner run record carries `isolation`: `sandbox` or
`env_only` (the weakest of what that scanner started).

## What `env_only` does not contain

It is not a security boundary against code execution. The tool runs as the same
user with the same filesystem and network. Code from a repository can read
whatever the worker can read (environment files, the state directory, on Linux
`/proc/<worker>/environ`), reach the database, and change the shared caches. A
child that starts its own session also escapes the group kill. macOS always runs
at this level.

The sandbox is not a complete boundary either: tools that need the network can
reach internal hosts, a tool can write to its own cache (module, build, database and
query-pack caches), which later scans read, so it can be poisoned, and there are
no CPU or memory limits.

## Container deployments

bubblewrap needs unprivileged user namespaces. Docker's default seccomp profile
and AppArmor policy commonly refuse them, as do some distributions
(`kernel.apparmor_restrict_unprivileged_userns=1`). Where the self-test fails the
level stays `env_only`. Operators who want the sandbox must allow user
namespaces for the scan worker (a seccomp profile permitting `clone`/`unshare`
of user, mount and pid namespaces) or set the sysctl on the host; check that the
run records say `sandbox` afterwards. The backend image ships bubblewrap.

Until 2026-12-28 the sandbox could not start any tool in the backend image where
user namespaces were allowed: `/opt/venv/lib64` is a symbolic link and bubblewrap
0.12 refuses to mount onto one. The self-test did not notice, because it runs
without the Python environment. The scanner contracts now pass in a container
with `FORTKNOXX_SCANNER_SANDBOX=bwrap`. Docker Desktop's own Linux refuses user
namespaces to ordinary accounts, so there the level stays `env_only`.

## Not covered by the launcher

- The local Docker client that starts ZAP (`scanners/zap/runtime.py`) uses the
  launcher with `host_service=True`: allow-listed environment and a process
  group that ends with the scan, but the worker's HOME (the client finds its
  Docker context there) and no sandbox. The container is ZAP's sandbox; in
  production the scanner broker starts it.
- `services/specialist_containers.py` is called by nothing; `scanner_contracts/`
  runs git on fixture files of its own.

`git` for the checkout (`services/scan_pipeline/repo_clone.py`) and the fix
check's `git apply` and Checkov run go through the launcher like any tool. A
test (`tests/test_scanner_launch_enforcement.py`) fails when any other backend
file starts a process.
- `prowler`, `kube-bench`, `kube-hunter` use the launcher with `cloud=True`: they
  inspect an account or cluster, never scanned code, so they keep the account's
  HOME and are not sandboxed.

## Consequences

- A new wrapper that starts a process itself fails
  `tests/test_scanner_launch_enforcement.py`, and must declare `needs_network`.
- Settings that lived only in the worker's dotfiles (`~/.gitconfig` for the
  history fetch, `~/.npmrc` registry logins, `go env -w`, `~/.snyk` logins,
  a nuclei config file) are no
  longer read. Set the matching environment variable or FortKnoxx setting.
- A wrapper that passes a relative path to a tool gets a `ValueError`.
- A tool with an empty HOME would check for updates on every run; the launcher
  switches those checks off.

## Repository-controlled configuration per tool

The launcher limits what a tool can reach; it does not stop a tool from doing
what the scanned repository's own files tell it to. Each wrapper therefore
closes that itself. "View" means a private copy of the checkout, or of parts of
it, made by `utils/checkout_view.py`. Before any tool runs, the clone step
removes links that lead out of the checkout and special files
(`utils/checkout_links.py`); the count is in the scan's `status_reasons`, and no
wrapper writes into the checkout through a path the repository controls.

A tool starts in its private HOME unless its wrapper names another folder: never
in the checkout or the worker's own folder by default, with or without the
sandbox. Several tools read configuration from wherever they are started. A
wrapper that names a folder inside the checkout (or a view of it) says so in its
row. Paths a wrapper declares to the launcher must be absolute.

Tests: **R** = run with the real tool, **C** = the launch is captured (the tool
needs the internet or a login, or is not installed). They are in
`tests/test_repository_tool_config.py`, `tests/test_package_tool_config.py`,
`tests/test_manifest_tool_config.py` and
`tests/test_tool_working_folder.py`; the last runs the real tools behind a
stand-in bubblewrap that starts them where the sandbox would. CI runs the
suite on Linux with the real bubblewrap; tests whose tool is a stand-in script
switch it off.

| Tool | Repository files it reads | What they could do | Control applied | Tested |
| --- | --- | --- | --- | --- |
| SQLFluff | `.sqlfluff`, `setup.cfg`, `tox.ini`, `pep8.ini`, `pyproject.toml` (also nested), `.sqlfluffignore`, `-- sqlfluff:` lines | Import Python (`library_path`, jinja templater) | `--ignore-local-config`, `--disregard-sqlfluffignores`, `--templater raw`, `--library-path none` | R |
| Checkov | `.checkov.yaml`, `.checkov.yml` | Download and import Python (`external-checks-git`/`-dir`) | View without them (any capitalisation), `--directory=` form, private working folder, `--external-checks-dir` set to an empty folder | R |
| Pylint | `pylintrc` and friends; the repository's modules | `init-hook`; astroid imports `gi` from the repository | `--rcfile=/dev/null`; imports from the repository blocked (`utils/python_guard.py`) | R |
| pydeps | `.pydeps`, `setup.cfg`, `pyproject.toml`, `tox.ini`; the repository's modules | Run a program (`display`); `import yaml` ran the repository's `yaml.py` | `--no-config --noshow`; imports from the repository blocked | R |
| flake8 | `.flake8`, `setup.cfg`, `tox.ini` | `local-plugins` imports Python | `--isolated` | R |
| Bandit | `.bandit` anywhere | Redirect the scan outside the checkout; stop Bandit | `--ini` with an empty private file | R |
| radon | `radon.cfg`, `setup.cfg` of the working folder | Write a file (`output_file`) | Private working folder | R |
| ESLint | config files, `package.json`, `node_modules`, `.gitignore` | Load JavaScript | `--no-eslintrc`, plugins resolved next to ESLint, legacy mode; our config in a private folder | R |
| Pyre | `.pyre_configuration*`, `.watchmanconfig` | Name the program Pyre starts | Started in a view with `.py`/`.pyi` and our configuration only | R |
| Brakeman | `config/brakeman.yml` | Load Ruby checks | View without it | C |
| KICS | `kics.config` | Point at the repository's queries, output paths | View without it | C |
| Horusec | `horusec-config.json` | Write a log file anywhere, send results to a server | Left out of the copy; `--config-file-path` with our file | R |
| CodeQL (off by default) | build scripts | Autobuild runs them | `--build-mode=none`; Go and C/C++ reported as not analysed; database in a private folder mounted into both launches | C |
| Snyk | build files, `.npmrc`, `.yarnrc` | Gradle, Maven and `setup.py` run repository code | `snyk test` sees only manifests that are read statically; the others are reported as not checked. `snyk code` builds nothing | C |
| npm / yarn audit | `.npmrc`, `.yarnrc*`, `packageManager` | Send the lock file to any server; run another Yarn | View with manifests and lock files only; `YARN_IGNORE_PATH`, `COREPACK_ENABLE_PROJECT_SPEC=0` | R (npm), C |
| pip-audit | requirement files | Building a package runs `setup.py` | Only `name==version` lines, `--no-deps --disable-pip`, private folder | C |
| promptfoo (off by default) | `promptfooconfig.*` | `exec:` and script providers run code, by design | Not run unless `FORTKNOXX_PROMPTFOO_TRUST_REPOSITORY=1`; the scanner says why | C |
| gosec | `go.mod`, `#cgo` lines | Name another toolchain; run the C compiler | `GOTOOLCHAIN=local`, `CGO_ENABLED=0`; files using cgo reported as not checked | R |
| govulncheck step | as gosec | as gosec | `GOTOOLCHAIN=local`, `CGO_ENABLED=0` | existing tests |
| OSV-Scanner | `osv-scanner.toml`, `go.mod` | Ignore findings; Go call analysis builds the code | `--no-call-analysis=go` | R (flag) |
| ShellCheck | `.shellcheckrc` | Read other files, disable rules | `--norc` | R |
| Semgrep, njsscan | `.semgrepignore`; `.njsscan` is not copied | Exclude files; no code | Rules passed by flag | contract |
| Gitleaks | `.gitleaks.toml`, `.gitleaksignore` | Suppress findings; no code | Left to the pull-request suppression rules | R |
| TruffleHog | none without `--config` | - | - | contract |
| Trivy | `trivy.yaml`, `.trivyignore`, `trivy-secret.yaml` of the working folder | Send the scan to any server, write files, suppress | Private working folder | R |
| Grype | `.grype.yaml`, `.grype/config.yaml` of the working folder | Download the database from any server, suppress | Private working folder | R |
| Syft | `.syft.yaml` of the working folder | Redirect output, suppress | Private working folder | R |
| cargo-audit | `.cargo/config.toml`, `.cargo/audit.toml` of the working folder | A cargo alias `audit` runs the repository's code; ignore advisories | `cargo-audit` called directly (no cargo aliases), private working folder, lock file passed by flag. Not yet wired into the pipeline | R (cargo) |
| hadolint | `.hadolint.yaml` of the working folder and HOME | Suppress rules | Private working folder | R |
| cyclonedx-py | `-r`, `-c` lines in `requirements.txt` | Read any file the worker can read into the SBOM | A copy holding only the lines that are a package name with a version (read past a byte order mark); other requirement lines are reported as not included; private working folder | R |
| license-checker | `package.json`, installed `node_modules` manifests | No code | `--start`, private working folder | R |
| SpotBugs | class files only | - | No build is run | - |
| Kubescape | manifests only | - | No build is run | - |
| zizmor, skill-scanner | `zizmor.yml`; unverified | Suppress | Not installed here: not verified | - |
| git | `.gitattributes`, `.gitmodules` | Filters and drivers need local configuration | No submodules, no LFS download, hooks cannot be committed | R |

What this does not cover: Checkov runs `helm template --dependency-update` and
Kustomize where those are installed, and Trivy and OSV-Scanner follow the
package repositories a `pom.xml` names. Both reach the network at addresses the
repository chose; neither runs its code.

## Follow-ups

- [x] Move the ZAP runners and the checkout's git to the launcher.
- [ ] Run the sandbox tests on Linux in CI (`tests/test_scanner_sandbox.py`).
- [ ] Decide on a low-privilege scan worker for hosts without user namespaces.
- [ ] Show `isolation` in reports and the coverage view.
