"""Nuclei's two uses. The JSON below is cut from what Nuclei 3 really printed."""

from __future__ import annotations

import json
import subprocess

import pytest

from scanners import nuclei_scanner
from scanners.problems import start_collecting

HEADER = {
    "template": "http/misconfiguration/http-missing-security-headers.yaml",
    "template-id": "http-missing-security-headers",
    "info": {"name": "HTTP Missing Security Headers", "severity": "info", "classification": {"cve-id": None}},
    "matched-at": "http://shop.test:3000",
}
KEY = {
    "template": "file/keys/private-key.yaml",
    "template-id": "private-key",
    "info": {"name": "Private Key Detect", "severity": "high"},
    "type": "file",
}


@pytest.fixture
def installed(monkeypatch, tmp_path):
    (tmp_path / "templates" / "file").mkdir(parents=True)
    monkeypatch.setenv("FORTKNOXX_NUCLEI_TEMPLATES", str(tmp_path / "templates"))
    monkeypatch.setattr(nuclei_scanner, "_nuclei_binary", lambda: "/opt/nuclei")
    return tmp_path


def _live(monkeypatch, *lines: str) -> list[tuple]:
    commands: list[tuple] = []

    class _Process:
        returncode = 0

        async def communicate(self):
            return "\n".join(lines).encode(), b""

    async def launch(*cmd, **kwargs):
        commands.append(cmd)
        return _Process()

    monkeypatch.setattr("utils.scanner_proc.create_subprocess_exec", launch)
    return commands


def _files(monkeypatch, stdout: str = "", error: Exception | None = None) -> list[tuple[list, dict]]:
    commands: list[tuple[list, dict]] = []

    def run(cmd, **kwargs):
        commands.append((cmd, kwargs))
        if error:
            raise error
        return subprocess.CompletedProcess(cmd, 0, stdout, "")

    monkeypatch.setattr("utils.scanner_proc.run", run)
    return commands


@pytest.mark.asyncio
async def test_should_never_contact_public_callback_servers_or_update_during_a_scan(installed, monkeypatch):
    live, files = _live(monkeypatch), _files(monkeypatch)

    await nuclei_scanner.scan_url("http://shop.test:3000", ["http/exposures/"])
    await nuclei_scanner.scan(str(installed))

    for command in (live[0], files[0][0]):
        assert {"-no-interactsh", "-disable-update-check"} <= set(command)


@pytest.mark.asyncio
async def test_should_not_follow_a_redirect_to_another_host(installed, monkeypatch):
    commands = _live(monkeypatch)

    await nuclei_scanner.scan_url("http://shop.test:3000", ["http/exposures/"])

    assert "-follow-host-redirects" in commands[0]


@pytest.mark.asyncio
async def test_should_name_the_matcher_when_one_template_matches_several_times(installed, monkeypatch):
    names = ("strict-transport-security", "content-security-policy")
    _live(monkeypatch, *(json.dumps({**HEADER, "matcher-name": name}) for name in names))

    found = await nuclei_scanner.scan_url("http://shop.test:3000", ["http/misconfiguration/"])

    assert [f["title"] for f in found] == [f"HTTP Missing Security Headers: {name}" for name in names]
    assert found[0]["url"] == "http://shop.test:3000" and found[0]["file_path"] == "/"


@pytest.mark.asyncio
async def test_should_report_output_it_cannot_read(installed, monkeypatch):
    _live(monkeypatch, json.dumps(HEADER), "[INF] something else", "3")
    problems = start_collecting()

    assert len(await nuclei_scanner.scan_url("http://shop.test:3000", ["http/exposures/"])) == 1
    assert problems == ["2 lines of Nuclei's output could not be read"]


@pytest.mark.asyncio
async def test_should_scan_a_checkout_as_files_without_network(installed, monkeypatch):
    raw = {
        **KEY,
        "matched-at": f"{installed}/deploy/id_rsa",
        "extracted-results": ["BEGIN RSA " + "PRIVATE KEY"],
    }
    commands = _files(monkeypatch, json.dumps(raw))

    found = await nuclei_scanner.scan(str(installed))

    command, options = commands[0]
    assert "-file" in command and str(installed / "templates" / "file") in command
    assert options["needs_network"] is False
    assert [(f["file_path"], f["severity"], f["cwe"]) for f in found] == [
        ("deploy/id_rsa", "high", "CWE-798")
    ]


@pytest.mark.asyncio
async def test_should_not_keep_the_secret_a_key_template_extracts(installed, monkeypatch):
    secret = "AKIA" + "IOSFODNN7EXAMPLA"
    raw = {**KEY, "matched-at": f"{installed}/.env", "extracted-results": [secret]}
    _files(monkeypatch, json.dumps(raw))

    assert secret not in json.dumps(await nuclei_scanner.scan(str(installed)))


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["binary", "templates"])
async def test_should_say_so_when_nuclei_or_its_templates_are_missing(installed, monkeypatch, missing):
    if missing == "binary":
        monkeypatch.setattr(nuclei_scanner, "_nuclei_binary", lambda: None)
    else:
        (installed / "templates" / "file").rmdir()
    commands, problems = _files(monkeypatch), start_collecting()

    assert await nuclei_scanner.scan(str(installed)) == []
    assert len(problems) == 1 and "not installed" in problems[0] and not commands


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("nuclei", 300), FileNotFoundError("nuclei")])
async def test_should_report_a_file_scan_that_did_not_finish(installed, monkeypatch, error):
    _files(monkeypatch, error=error)
    problems = start_collecting()

    assert await nuclei_scanner.scan(str(installed)) == []
    assert len(problems) == 1
