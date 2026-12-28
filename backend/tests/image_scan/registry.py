"""A read-only image registry on this machine, serving one tiny image built here."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# An old Alpine with one system package and one Python package: both have known flaws.
FILES = {
    "etc/alpine-release": "3.10.0\n",
    "etc/os-release": 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.10.0\n',
    "lib/apk/db/installed": "C:Q1abc=\nP:musl\nV:1.1.22-r2\nA:x86_64\nS:1\nI:1\nT:musl\nU:x\nL:MIT\no:musl\nm:x\nt:1\nc:x\n\n",
    "usr/lib/python3.9/site-packages/Flask-0.12.dist-info/METADATA": "Metadata-Version: 2.1\nName: Flask\nVersion: 0.12\n",
}
_MANIFEST_TYPE = "application/vnd.docker.distribution.manifest.v2+json"


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _layer(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def build(files: dict[str, str] = FILES) -> tuple[bytes, dict[str, bytes]]:
    """The manifest and the blobs it names."""
    raw = _layer(files)
    packed = gzip.compress(raw, mtime=0)
    config = json.dumps({
        "architecture": "amd64", "os": "linux", "config": {},
        "rootfs": {"type": "layers", "diff_ids": [_sha(raw)]}, "history": [{"created_by": "fixture"}],
    }).encode()  # fmt: skip
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": _MANIFEST_TYPE,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(config),
                   "digest": _sha(config)},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(packed),
                    "digest": _sha(packed)}],
    }).encode()  # fmt: skip
    return manifest, {_sha(config): config, _sha(packed): packed}


class Registry:
    """``with Registry() as reg``: ``reg.host`` serves ``fixture/tiny:1`` with ``reg.digest``."""

    def __init__(self, *, deny: bool = False) -> None:
        manifest, blobs = build()
        self.digest = _sha(manifest)
        digest = self.digest

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def _send(
                self, code: int, body: bytes = b"", kind: str = "application/json", **headers: str
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                for name, value in headers.items():
                    self.send_header(name.replace("_", "-"), value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self) -> None:
                self.do_GET()

            def do_GET(self) -> None:
                last = self.path.rsplit("/", 1)[-1]
                if deny:
                    body = b'{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}'
                    self._send(401, body, WWW_Authenticate='Basic realm="fixture"')
                elif self.path in ("/v2/", "/v2"):
                    self._send(200, b"{}")
                elif "/manifests/" in self.path and last in ("1", digest):
                    self._send(200, manifest, _MANIFEST_TYPE, Docker_Content_Digest=digest)
                elif "/manifests/" in self.path:
                    self._send(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}')
                elif "/blobs/" in self.path and last in blobs:
                    self._send(200, blobs[last], "application/octet-stream")
                else:
                    self._send(404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}')

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host = f"127.0.0.1:{self._server.server_address[1]}"

    def __enter__(self) -> Registry:
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
