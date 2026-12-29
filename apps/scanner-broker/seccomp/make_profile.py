"""Build ``chromium.json``: Docker's default seccomp profile plus what Chromium's sandbox needs.

    python make_profile.py path/to/moby/profiles/seccomp/default.json

Chromium's own sandbox makes new namespaces and calls chroot inside them. Under
``--cap-drop=ALL`` the default profile refuses those calls, so one rule allows
them unconditionally. The kernel still demands the capability inside the new
user namespace. Nothing else differs from the file given.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SANDBOX_CALLS = ["clone", "setns", "unshare", "chroot"]


def derive(base: dict[str, Any]) -> dict[str, Any]:
    rule = {"names": SANDBOX_CALLS, "action": "SCMP_ACT_ALLOW"}
    return {**base, "syscalls": [*base["syscalls"], rule]}


if __name__ == "__main__":
    source = Path(sys.argv[1])
    profile = derive(json.loads(source.read_text()))
    Path(__file__).with_name("chromium.json").write_text(json.dumps(profile, indent=1) + "\n")
