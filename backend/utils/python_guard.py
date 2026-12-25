"""Start a Python tool so that it can never import a module of the scanned repository.

Pylint and pydeps put the repository on ``sys.path`` to resolve its imports.
From then on any import of theirs, also a lazy one of an ordinary name such as
``yaml`` or ``gi``, would run the repository's file. They read code from disk
and need no import to do that.
"""

from __future__ import annotations

import sys

_GUARD = """
import os, sys
from importlib.machinery import PathFinder

repo = os.path.realpath(sys.argv.pop(1))
module, function = sys.argv.pop(1).split(":")

def outside(entry):
    full = os.path.realpath(entry or ".")
    return full != repo and not full.startswith(repo + os.sep)

class OutsideRepository(PathFinder):
    @classmethod
    def find_spec(cls, name, path=None, target=None):
        return PathFinder.find_spec(name, [p for p in (sys.path if path is None else path) if outside(p)], target)

sys.meta_path[sys.meta_path.index(PathFinder)] = OutsideRepository
__import__(module)
sys.argv[0] = module
sys.exit(getattr(sys.modules[module], function)())
"""


def command(repo_path: str, entry_point: str, args: list[str]) -> list[str]:
    """``entry_point`` is ``module:function``. ``-P`` keeps the working folder off ``sys.path``."""
    return [sys.executable, "-P", "-c", _GUARD, repo_path, entry_point, *args]
