"""A bare Git repository and an in-process Git host for the pull request tests.

The host answers in the shapes of the current API references:
  GitHub  https://docs.github.com/en/rest/pulls/pulls
  GitLab  https://docs.gitlab.com/api/merge_requests/
"""

from __future__ import annotations

import asyncio
import functools
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from services.fix_pr import host

ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid", "GIT_COMMITTER_NAME": "t",
       "GIT_COMMITTER_EMAIL": "t@t.invalid", "PATH": "/usr/bin:/bin:/usr/local/bin"}  # fmt: skip
SOURCE = "eval(input())\n"
DIFF = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-eval(input())\n+int(input())\n"


def runs(test: Any) -> Any:
    """An async test as an ordinary one: the suite has no async plugin."""

    @functools.wraps(test)
    def call(*args: Any, **kwargs: Any) -> Any:
        return asyncio.run(test(*args, **kwargs))

    return call


def git(cwd: Path, *args: str) -> str:
    done = subprocess.run(["git", *args], cwd=cwd, env=ENV, capture_output=True, text=True, check=True)
    return done.stdout.strip()


class Remote:
    def __init__(self, root: Path) -> None:
        self.bare, self.work = root / "remote.git", root / "work"
        git(root, "init", "-q", "--bare", "-b", "main", str(self.bare))
        git(root, "init", "-q", "-b", "main", str(self.work))
        self.commit({"a.py": SOURCE, "README.md": "r\n"})

    def commit(self, files: dict[str, str]) -> str:
        for name, text in files.items():
            (self.work / name).parent.mkdir(parents=True, exist_ok=True)
            (self.work / name).write_text(text)
        git(self.work, "add", "-A")
        git(self.work, "commit", "-q", "-m", "seed")
        git(self.work, "push", "-q", str(self.bare), "main")
        return git(self.work, "rev-parse", "HEAD")

    def head(self, branch: str = "main") -> str:
        return git(self.bare, "rev-parse", f"refs/heads/{branch}")

    def branches(self) -> list[str]:
        return git(self.bare, "for-each-ref", "--format=%(refname:short)", "refs/heads").split()


class FakeHost:
    """Records every request. ``refuse`` = (status, message) for the next creations."""

    def __init__(self, remote: Remote) -> None:
        self.remote, self.pulls, self.requests = remote, [], []
        self.refuse: tuple[int, str] | None = None
        self.no_drafts = False
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self))
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def create(self, path: str, body: dict[str, Any]) -> tuple[int, Any]:
        gitlab = path.endswith("/merge_requests")
        if self.refuse:
            status, message = self.refuse
            return status, {"message": message}
        if self.no_drafts and body.get("draft"):
            return 422, {"message": "Validation Failed", "errors": [{"message": "Draft pull requests are not supported in this repository."}]}  # fmt: skip
        branch = body["source_branch" if gitlab else "head"]
        number = len(self.pulls) + 1
        sha = self.remote.head(branch)
        if gitlab:
            made = {"iid": number, "web_url": f"https://gitlab.example/a/b/-/merge_requests/{number}",
                    "state": "opened", "draft": body["title"].startswith("Draft:"), "sha": sha}  # fmt: skip
        else:
            made = {"number": number, "html_url": f"https://github.com/a/b/pull/{number}", "state": "open",
                    "draft": body["draft"], "head": {"ref": branch, "sha": sha}}  # fmt: skip
        self.pulls.append({"branch": branch, "answer": made, "sent": body})
        return 201, made

    def found(self, query: dict[str, list[str]]) -> list[Any]:
        wanted = (query.get("source_branch") or [query.get("head", [":"])[0].split(":", 1)[1]])[0]
        return [p["answer"] for p in self.pulls if p["branch"] == wanted]


def _handler(fake: FakeHost) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            """Quiet."""

        def _answer(self, status: int, body: Any) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            url = urlsplit(self.path)
            fake.requests.append(("GET", self.path, dict(self.headers)))
            self._answer(200, fake.found(parse_qs(url.query)))

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            fake.requests.append(("POST", self.path, dict(self.headers)))
            self._answer(*fake.create(urlsplit(self.path).path, body))

    return Handler


def point_at(monkeypatch: Any, remote: Remote, fake: FakeHost, kind: str = "github") -> None:
    """The only seam: where the repository and its API are."""
    target = host.Target(kind, str(remote.bare), fake.url, "a/b")
    monkeypatch.setattr(host, "target_for", lambda repo: target)
    monkeypatch.setenv("FORTKNOXX_SCANNER_SANDBOX", "off")  # the bare repository lies outside the checkout
