#!/usr/bin/env bash
# Fetch benchmark datasets at pinned versions. Idempotent.
#
# Portable to macOS's bash 3.2 (no associative arrays). Every dataset is
# pinned (git commit or archive SHA-256) so `make benchmark` reproduces the
# numbers published in docs/benchmarks/latest.md.

set -euo pipefail
cd "$(dirname "$0")"

clone_pinned() {  # name url sha
    local name="$1" url="$2" sha="$3"
    if [ -d "$name/.git" ]; then
        echo "✓ $name present"
    else
        echo "→ cloning $name"
        git clone --quiet "$url" "$name"
    fi
    git -C "$name" fetch --quiet --depth 1 origin "$sha" 2>/dev/null || true
    git -C "$name" -c advice.detachedHead=false checkout --quiet "$sha"
}

fetch_archive() {  # name url sha256
    local name="$1" url="$2" sha="$3" tmp
    if [ -d "$name" ] && [ -n "$(ls -A "$name" 2>/dev/null)" ]; then
        echo "✓ $name present"
        return
    fi
    echo "→ downloading $name"
    tmp="$(mktemp -d)"
    curl -fsSL -o "$tmp/archive.zip" "$url"
    echo "$sha  $tmp/archive.zip" | shasum -a 256 -c - >/dev/null \
        || { echo "✗ checksum mismatch for $name — refusing to unpack" >&2; rm -rf "$tmp"; exit 1; }
    mkdir -p "$name"
    unzip -q "$tmp/archive.zip" -d "$name"
    rm -rf "$tmp"
}

# OWASP Benchmark (Java, 2,740 labelled cases incl. 1,325 safe ones).
clone_pinned owasp_benchmark https://github.com/OWASP-Benchmark/BenchmarkJava.git \
    10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17

# SecurityEval (Python, positive-only).
clone_pinned security_eval https://github.com/s2e-lab/SecurityEval.git \
    6f4fb70f782c6d47b02ea24341e8ef8c1eb04a6a

# NIST Juliet Java 1.3 (held-out set; the old GitHub mirror no longer exists).
fetch_archive juliet_java \
    https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip \
    d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60

# Sources of the live-scan targets (benchmarks/dast), only when asked: fetch.sh live
if [ "${1:-}" = "live" ]; then
    clone_pinned juice_shop https://github.com/juice-shop/juice-shop.git \
        c8c407d503ce9c8e6582b39b40db84db06989744
    clone_pinned nodegoat https://github.com/OWASP/NodeGoat.git \
        c5cb68a7084e4ae7dcc60e6a98768720a81841e8
    clone_pinned vampi https://github.com/erev0s/VAmPI.git \
        9d79f9dc3cdab2ed27028d52586bf2368cff3aa6
    clone_pinned crapi https://github.com/OWASP/crAPI.git \
        4f7d4cb8cb65c94a471f1c55af6a134a15e81564
    clone_pinned railsgoat https://github.com/OWASP/railsgoat.git \
        f5951f13089d85c979de09e7da3c8c0fb982f94a
fi

echo "Done."
