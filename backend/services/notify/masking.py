"""``mask_secrets`` for message text that is full of paths, packages and advisory ids.

Its "looks random" test was made for lines of source: applied as it is, it hides
``src/api/v2/orders.py``, ``log4j-core-2.14.1-SNAPSHOT`` and every GHSA id.
"""

from __future__ import annotations

import re

from engines.triage.secret_tier import looks_random
from services.scan_pipeline.llm_review import mask_secrets

_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-.]{16,}")
_HELD = re.compile("\x00(\\d+)\x00")
# What a provider puts in front of the keys it issues: never a name, however short the parts.
_ISSUED = re.compile(
    r"(^|/)(sk[-_]|pk_|rk_|whsec_|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza|eyJ)"
)
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


# A file name ending like this is judged word by word: "S3ToEc2Sync.tsx" is not a key.
_SOURCE_FILE = re.compile(
    r"\.(py|jsx?|tsx?|mjs|cjs|java|kt|scala|go|rb|php|cs|c|h|cc|cpp|hpp|rs|swift|sql|sh|vue|svelte"
    r"|html|tf|ya?ml|json|xml|toml|gradle)\.*$"
)
# CamelCase as people write it: after the first word, each one starts with a capital.
_CAMEL = re.compile(r"[a-z]*\d*(?:[A-Z][a-z]*\d*)*")
_ADVISORY = re.compile(r"(^|/)(CVE|GHSA)-", re.I)


def _is_identifier(part: str) -> bool:
    """A class or function name with numbers in it. Random characters rarely read like this."""
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", part)
    if not (_CAMEL.fullmatch(part) and re.search(r"[a-z]{3}", part)):
        return False
    return len(re.findall(r"\d+", part)) <= 2 and sum(map(len, words)) / len(words) >= 1.8


def _is_mostly_mixed(parts: list[str]) -> bool:
    """ "k3j9-x8q2-m5n7": names are mostly whole words and numbers, not letters mixed with digits."""
    mixed = sum(bool(re.search(r"[A-Za-z]", p) and re.search(r"\d", p)) for p in parts)
    return mixed * 2 > len(parts)


def _is_scrambled(part: str) -> bool:
    """Both cases with digits in two or more places: "Zq8Lm2Xv", not "S3Upload" or "c2jp"."""
    mixed = re.search(r"[a-z]", part) and re.search(r"[A-Z]", part)
    return bool(mixed) and len(part) >= 6 and len(re.findall(r"\d+", part)) >= 2


def _is_name(token: str) -> bool:
    """Random as a whole but in none of its parts: a path, a package or an id.

    "/" only separates parts of a file name or an all-lowercase path: base64 keys hold it too.
    """
    if _ISSUED.search(token) or _UUID.search(token):
        return False
    separators = r"[-._/]" if "." in token or token == token.lower() else r"[-._]"
    parts = [p for p in re.split(separators, token) if p]
    flagged = [p for p in parts if looks_random(p) or _is_scrambled(p)]
    if _SOURCE_FILE.search(token):
        return all(_is_identifier(p) for p in flagged)
    return not flagged and (bool(_ADVISORY.search(token)) or not _is_mostly_mixed(parts))


def mask_names(text: str) -> str:
    """Hide keys and passwords, keep names. ``text`` must hold no NUL (callers strip controls)."""
    kept: list[str] = []

    def hold(match: re.Match[str]) -> str:
        token = match.group()
        if not (looks_random(token) and _is_name(token)):
            return token
        kept.append(token)
        return f"\x00{len(kept) - 1}\x00"

    masked = mask_secrets(_TOKEN.sub(hold, text))
    return _HELD.sub(lambda m: kept[int(m.group(1))], masked)
