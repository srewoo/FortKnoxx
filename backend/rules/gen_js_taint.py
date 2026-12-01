"""Generate rules/fortknoxx/js-web.yaml (JavaScript / TypeScript web apps).

WHY generated: Semgrep's YAML loader rejects anchors, and the request-source
list repeats in every taint rule. Run ``python rules/gen_js_taint.py``.

Sources: Express-style ``req.body`` / ``req.query`` (attacker-shaped, can be
objects via qs/JSON) and ``req.params`` / ``req.headers`` / ``req.cookies``
(strings). NoSQL rules use only body/query, since string params cannot carry
query operators.
"""

from __future__ import annotations

from pathlib import Path

import yaml

LANGS = ["javascript", "typescript"]


def _req(*attrs: str) -> list[dict]:
    return [{"patterns": [
        {"pattern-either": [{"pattern": f"$REQ.{a}"} for a in attrs]},
        {"metavariable-regex": {"metavariable": "$REQ", "regex": "^(req|request|ctx\\.request)$"}},
    ]}]


ALL_SOURCES = _req("body", "query", "params", "headers", "cookies")
OBJECT_SOURCES = _req("body", "query")
TYPE_SANITIZERS = [{"pattern": p} for p in (
    "String(...)", "Number(...)", "parseInt(...)", "parseFloat(...)", "Boolean(...)",
    "$X.toString()", "mongoSanitize(...)", "sanitize(...)", "escape(...)", "validator.escape(...)",
)]


def meta(cwe: str, owasp: str, confidence: str = "HIGH") -> dict:
    return {"cwe": cwe, "owasp": owasp, "category": "security", "confidence": confidence, "source": "fortknoxx"}


def taint(rid, cwe, owasp, msg, sinks, *, sources=ALL_SOURCES, sanitizers=(), severity="ERROR", confidence="HIGH"):
    return {
        "id": rid, "languages": LANGS, "severity": severity, "message": msg,
        "metadata": meta(cwe, owasp, confidence), "mode": "taint",
        "pattern-sources": sources,
        "pattern-sanitizers": [*TYPE_SANITIZERS, *({"pattern": s} for s in sanitizers)],
        "pattern-sinks": [{"patterns": [
            {"pattern-either": [{"pattern": s} for s in sinks]},
            {"focus-metavariable": "$X"},
        ]}],
    }


RULES = [
    {
        "id": "fortknoxx-js-angular-bypass-sanitizer",
        "languages": LANGS, "severity": "ERROR",
        "message": "Angular's DomSanitizer is bypassed for a non-constant value. If it can contain user data this is XSS; sanitize instead of bypassing.",
        "metadata": meta("CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "A03:2021 - Injection"),
        "patterns": [
            {"pattern": "$S.$BYPASS($X)"},
            {"metavariable-regex": {"metavariable": "$BYPASS", "regex": "^bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)$"}},
            {"pattern-not": "$S.$BYPASS(\"...\")"},
        ],
    },
    {
        **taint(
            "fortknoxx-js-nosql-injection",
            "CWE-943: Improper Neutralization of Special Elements in Data Query Logic", "A03:2021 - Injection",
            "Request body/query data is used inside a NoSQL query object. Objects such as {\"$ne\": null} change the query's meaning; cast to a primitive or use mongo-sanitize.",
            [],
            sources=OBJECT_SOURCES,
        ),
        # WHY hand-built sinks: ORM calls look identical but are not NoSQL.
        # Sequelize/TypeORM `where:` objects use Symbol operators (string keys
        # like "$ne" are inert since Sequelize v5), and `instance.update({..})`
        # sets attributes. Mongo/MarsDB update* take (query, update): require
        # two arguments so a one-arg attribute update never matches.
        "pattern-sinks": [{"patterns": [
            {"pattern-either": [
                *({"pattern": f"$COL.{m}($X, ...)"} for m in (
                    "find", "findOne", "findOneAndDelete", "deleteOne", "deleteMany", "remove",
                    "count", "countDocuments")),
                *({"pattern": f"$COL.{m}($X, $U, ...)"} for m in (
                    "update", "updateOne", "updateMany", "findOneAndUpdate", "findOneAndReplace", "replaceOne")),
            ]},
            {"pattern-not": "$COL.$M({..., where: $W, ...}, ...)"},
            {"pattern-not": "$COL.$M($V, {..., where: $W, ...}, ...)"},
            {"focus-metavariable": "$X"},
        ]}],
    },
    {
        "id": "fortknoxx-js-nosql-where-dynamic",
        "languages": LANGS, "severity": "ERROR",
        "message": "A MongoDB $where clause is built from a variable; $where executes JavaScript, so any untrusted part is code injection. Use query operators instead.",
        "metadata": meta("CWE-943: Improper Neutralization of Special Elements in Data Query Logic", "A03:2021 - Injection"),
        "patterns": [
            {"pattern-either": [{"pattern": "{..., $where: $X, ...}"}, {"pattern": "{..., \"$where\": $X, ...}"}]},
            {"pattern-not": "{..., $where: \"...\", ...}"},
            {"pattern-not": "{..., \"$where\": \"...\", ...}"},
        ],
    },
    {
        "id": "fortknoxx-js-url-allowlist-substring",
        "languages": LANGS, "severity": "WARNING",
        "message": "A URL is checked against an allow-list by substring match; 'https://evil.com/?https://allowed.com' passes. Parse the URL and compare origin/host exactly.",
        "metadata": meta("CWE-183: Permissive List of Allowed Inputs", "A01:2021 - Broken Access Control", "MEDIUM"),
        "patterns": [
            {"pattern-either": [
                {"pattern-inside": "for (const $A of $LIST) { ... }"},
                {"pattern-inside": "for (let $A of $LIST) { ... }"},
                {"pattern-inside": "$LIST.some(($A) => ...)"},
                {"pattern-inside": "$LIST.some(function ($A) { ... })"},
            ]},
            {"pattern-either": [{"pattern": "$URL.includes($A)"}, {"pattern": "$URL.indexOf($A)"}]},
            {"metavariable-regex": {"metavariable": "$URL", "regex": "(?i)(url|uri|redirect|target|href|origin|host|next|return|link|dest)"}},
        ],
    },
    taint(
        "fortknoxx-js-ssrf",
        "CWE-918: Server-Side Request Forgery (SSRF)", "A10:2021 - Server-Side Request Forgery",
        "Request data controls the URL of an outbound HTTP request (SSRF). Allow-list hosts and block internal address ranges.",
        ["needle.get($X, ...)", "needle.post($X, ...)", "needle($M, $X, ...)", "axios.get($X, ...)", "axios.post($X, ...)",
         "axios($X, ...)", "request($X, ...)", "request.get($X, ...)", "http.get($X, ...)", "https.get($X, ...)",
         "http.request($X, ...)", "https.request($X, ...)", "fetch($X, ...)", "got($X, ...)", "got.get($X, ...)",
         "superagent.get($X)"],
        sanitizers=("isAllowedHost(...)", "new URL(...).hostname"),
    ),
    taint(
        "fortknoxx-js-log-injection",
        "CWE-117: Improper Output Neutralization for Logs", "A09:2021 - Security Logging and Monitoring Failures",
        "Request data is written to a log without neutralising CR/LF, allowing forged log entries.",
        ["console.log(..., $X, ...)", "console.info(..., $X, ...)", "console.warn(..., $X, ...)",
         "console.error(..., $X, ...)", "$LOGGER.info(..., $X, ...)", "$LOGGER.warn(..., $X, ...)",
         "$LOGGER.error(..., $X, ...)", "$LOGGER.debug(..., $X, ...)"],
        sanitizers=("$S.replace(...)", "encodeURIComponent(...)", "JSON.stringify(...)"),
        severity="WARNING", confidence="MEDIUM",
    ),
    {
        "id": "fortknoxx-js-template-autoescape-off",
        "languages": LANGS, "severity": "ERROR",
        "message": "HTML auto-escaping is disabled for the template engine; every interpolated value becomes an XSS sink.",
        "metadata": meta("CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "A03:2021 - Injection"),
        "pattern-either": [
            {"pattern": "swig.setDefaults({..., autoescape: false, ...})"},
            {"pattern": "$NUNJ.configure(..., {..., autoescape: false, ...})"},
            {"pattern": "Handlebars.compile($T, {..., noEscape: true, ...})"},
            {"pattern": "$HB.compile($T, {..., noEscape: true, ...})"},
            {"pattern": "new $EJS.Template(..., {..., escape: false, ...})"},
        ],
    },
    {
        "id": "fortknoxx-js-redos-nested-quantifier",
        "languages": LANGS, "severity": "WARNING",
        "message": "Regular expression contains a quantified group that is itself quantified, e.g. (a+)+; crafted input causes catastrophic backtracking (ReDoS).",
        "metadata": meta("CWE-1333: Inefficient Regular Expression Complexity", "A05:2021 - Security Misconfiguration", "MEDIUM"),
        # Classic ambiguous form only: ONE quantified atom inside a quantified
        # group, e.g. (a+)+, ([0-9]+)+, (\d*)*, (.*)*. Groups that start with a
        # mandatory literal (lodash's (?:\\.[^\\}]*)*) cannot backtrack
        # catastrophically and are not matched.
        "pattern-regex": r"\((?:\?:)?(?:\[[^\]\n]+\]|\\[dDwWsS]|\.|[A-Za-z0-9])[+*]\)[+*{]",
    },
]


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: object) -> bool:
        return True


def main() -> None:
    out = Path(__file__).resolve().parent / "fortknoxx" / "js-web.yaml"
    header = (
        "# GENERATED by backend/rules/gen_js_taint.py — edit the generator, not this file.\n"
        "# FortKnoxx JavaScript/TypeScript web pack. Fixtures: js-web.ts (semgrep --test).\n"
    )
    out.write_text(header + yaml.dump({"rules": RULES}, Dumper=_NoAliasDumper, sort_keys=False, width=120))
    print(f"wrote {len(RULES)} rules -> {out}")


if __name__ == "__main__":
    main()
