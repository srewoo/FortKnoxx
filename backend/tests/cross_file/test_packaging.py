"""The engine is pinned by version and digest, and the installer refuses anything else."""

from __future__ import annotations

import os
import subprocess

from scanner_contracts.cases import CASES

from .support import BACKEND

SCRIPT = BACKEND / "docker" / "install-scanner-binaries.sh"
# The digests GitHub publishes for the v2.2.0 release assets (docs/adr/ADR-029).
PINNED = {
    "opengrep_linux_x86": "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74",
    "opengrep_linux_aarch64": "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca",
    "opengrep_osx_arm64": "d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618",
}


def test_each_release_asset_is_pinned_with_its_digest():
    rows = [line for line in SCRIPT.read_text().splitlines() if line.startswith("opengrep|")]
    for asset, digest in PINNED.items():
        assert any(digest in row and f"/v2.2.0/{asset}|" in row for row in rows), asset


def test_the_image_installs_every_pinned_tool():
    assert "RUN /tmp/install-scanner-binaries.sh /opt/scanners\n" in (BACKEND / "Dockerfile").read_text()


def test_a_download_with_another_digest_is_refused(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    fake = tools / "curl"
    fake.write_text('#!/bin/sh\nwhile [ "$1" != "-o" ]; do shift; done\necho tampered > "$2"\n')
    fake.chmod(0o755)
    destination = tmp_path / "installed"
    done = subprocess.run(  # noqa: S603
        ["/bin/sh", str(SCRIPT), str(destination), "opengrep"],
        env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode != 0
    assert "checksum mismatch" in done.stderr
    assert list(destination.iterdir()) == []


def test_there_is_a_contract_case_with_the_flow_in_two_files():
    (case,) = (case for case in CASES if case.scanner == "cross_file")
    assert len([name for name in case.files if name.endswith(".py")]) == 2
