#!/bin/sh
# Download the scanner binaries at pinned versions and verify each SHA-256
# before unpacking. Single source of truth for the backend image, the nightly
# contract workflow and install_all_scanners.sh (Linux).
#
#   install-scanner-binaries.sh <dest-dir> [name ...]     (default: all)
#
# Digests are the ones GitHub publishes for each release asset. To upgrade,
# change version and both digests together, and prefer releases that are a few
# weeks old: scanner supply chains get attacked (Trivy, March 2026).
set -eu

DEST="$1"; shift
case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
GH=https://github.com

# name | arch | sha256 | url | path inside the archive ("-" = the file is the binary)
table() {
    cat <<TABLE
gitleaks|amd64|551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb|$GH/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz|gitleaks
gitleaks|arm64|e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080|$GH/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz|gitleaks
trivy|amd64|c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6|$GH/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz|trivy
trivy|arm64|fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595|$GH/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz|trivy
grype|amd64|f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538|$GH/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz|grype
grype|arm64|819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da|$GH/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_arm64.tar.gz|grype
syft|amd64|ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b|$GH/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz|syft
syft|arm64|8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6|$GH/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_arm64.tar.gz|syft
trufflehog|amd64|b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69|$GH/trufflesecurity/trufflehog/releases/download/v3.100.1/trufflehog_3.100.1_linux_amd64.tar.gz|trufflehog
trufflehog|arm64|017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452|$GH/trufflesecurity/trufflehog/releases/download/v3.100.1/trufflehog_3.100.1_linux_arm64.tar.gz|trufflehog
osv-scanner|amd64|fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8|$GH/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64|-
osv-scanner|arm64|983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81|$GH/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64|-
hadolint|amd64|a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244|$GH/hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-x86_64|-
hadolint|arm64|1456de767eff1cdd566a4a2f73d600f98d9f7af7e010212de98b40a02e02802e|$GH/hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-arm64|-
gosec|amd64|3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb|$GH/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_amd64.tar.gz|gosec
gosec|arm64|0867994920453070a5d6a713e35921a3058473e5c3bf777fdd5a2d6f95313fda|$GH/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_arm64.tar.gz|gosec
shellcheck|amd64|11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e|$GH/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.x86_64.tar.gz|shellcheck-v0.12.0/shellcheck
shellcheck|arm64|67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed|$GH/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.aarch64.tar.gz|shellcheck-v0.12.0/shellcheck
opengrep|amd64|c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74|$GH/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_x86|-
opengrep|arm64|135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca|$GH/opengrep/opengrep/releases/download/v2.2.0/opengrep_linux_aarch64|-
opengrep|osx-arm64|d7883ca87e3f6370cf3c86719ac478c688bbc91a6a959b52ed513b4e55f26618|$GH/opengrep/opengrep/releases/download/v2.2.0/opengrep_osx_arm64|-
TABLE
}

sha256_check() {  # macOS has shasum, not always sha256sum
    if command -v sha256sum >/dev/null; then sha256sum -c -; else shasum -a 256 -c -; fi
}

install_one() {
    arch="$ARCH"
    # Only Opengrep has a macOS build pinned here (for development machines).
    [ "$(uname -s)" != Darwin ] || arch="osx-$ARCH"
    row="$(table | grep "^$1|$arch|")" || { echo "no pinned build of $1 for $arch" >&2; exit 1; }
    sha="$(echo "$row" | cut -d'|' -f3)"; url="$(echo "$row" | cut -d'|' -f4)"; member="$(echo "$row" | cut -d'|' -f5)"
    tmp="$(mktemp -d)"
    curl -fsSL --retry 3 -o "$tmp/asset" "$url"
    echo "$sha  $tmp/asset" | sha256_check >/dev/null 2>&1 \
        || { echo "checksum mismatch for $1: refusing to install" >&2; rm -rf "$tmp"; exit 1; }
    if [ "$member" = "-" ]; then
        mv "$tmp/asset" "$DEST/$1"
    else
        tar -xzf "$tmp/asset" -C "$tmp" "$member" && mv "$tmp/$member" "$DEST/$1"
    fi
    chmod 0755 "$DEST/$1"; rm -rf "$tmp"
    echo "installed $1"
}

mkdir -p "$DEST"
# shellcheck disable=SC2046  # one argument per tool name is the point
[ $# -gt 0 ] || set -- $(table | cut -d'|' -f1 | sort -u)
for tool in "$@"; do install_one "$tool"; done
