#!/bin/sh
set -eu

DOWNLOAD_URL="https://github.com/sigp/secstant-cli-mcp/releases"

fail() {
    echo "error: $*" >&2
    exit 1
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$1" -o "$2" || fail "downloading $1 failed"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$1" || fail "downloading $1 failed"
    else
        fail "curl or wget is required"
    fi
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum < "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 < "$1" | cut -d ' ' -f 1
    else
        fail "sha256sum or shasum is required"
    fi
}

shell_word() {
    case "$1" in
        *[!A-Za-z0-9_/.:-]*) printf "'"; printf '%s' "$1" | sed "s/'/'\\\\''/g"; printf "'" ;;
        *) printf '%s' "$1" ;;
    esac
}

platform() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os" in
        Linux) os="linux" ;;
        Darwin) os="darwin" ;;
        *) fail "no secstant build for $os, on Windows run install.ps1 in PowerShell" ;;
    esac
    case "$arch" in
        x86_64 | amd64) arch="x64" ;;
        aarch64 | arm64) arch="arm64" ;;
        *) fail "no secstant build for $os on $arch" ;;
    esac
    if [ "$os" = "darwin" ] && [ "$arch" = "x64" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
        arch="arm64"
    fi
    if [ "$os" = "linux" ] && { ls /lib/ld-musl-* >/dev/null 2>&1 || ldd --version 2>&1 | grep -qi musl; }; then
        fail "no secstant build for musl Linux (Alpine)"
    fi
    echo "$os-$arch"
}

main() {
    base="${SECSTANT_DOWNLOAD_URL:-$DOWNLOAD_URL}"
    base="${base%/}"
    bin_dir="${SECSTANT_BIN_DIR:-$HOME/.local/bin}"
    version="${1:-${SECSTANT_VERSION:-}}"
    version="${version#v}"

    case "$base" in
        "") fail "no download address is set, set SECSTANT_DOWNLOAD_URL" ;;
        https://* | http://127.0.0.1 | http://127.0.0.1[:/]* | http://localhost | http://localhost[:/]*) ;;
        *) fail "$base is not an https address" ;;
    esac

    command -v tar >/dev/null 2>&1 || fail "tar is required"
    target="$(platform)"
    asset="secstant-$target.tar.gz"
    mkdir -p "$bin_dir"
    bin_dir="$(CDPATH='' cd -- "$bin_dir" && pwd)"
    [ ! -d "$bin_dir/secstant" ] || fail "$bin_dir/secstant is a directory"
    tmp="$(mktemp -d "$bin_dir/.secstant-install.XXXXXXXX")"
    trap 'rm -rf "$tmp"' EXIT

    if [ -z "$version" ]; then
        fetch "$base/latest/download/VERSION" "$tmp/VERSION"
        version="$(head -n 1 "$tmp/VERSION" | tr -d '[:space:]')"
    fi
    case "$version" in
        *[!0-9A-Za-z.+-]*) fail "$version is not a secstant version" ;;
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) fail "${version:-an empty value} is not a secstant version" ;;
    esac

    release="$base/download/v$version"
    fetch "$release/SHA256SUMS" "$tmp/SHA256SUMS"
    expected="$(awk -v name="$asset" '$2 == name { print $1 }' "$tmp/SHA256SUMS")"
    [ -n "$expected" ] || fail "secstant $version has no build for $target"

    fetch "$release/$asset" "$tmp/$asset"
    actual="$(sha256 "$tmp/$asset")"
    [ "$actual" = "$expected" ] || fail "the checksum of $asset is $actual, expected $expected"

    (cd "$tmp" && tar -xzf "$asset" secstant) || fail "$asset could not be unpacked"
    chmod +x "$tmp/secstant"
    installed="$("$tmp/secstant" --version 2>&1)" || fail "the downloaded secstant does not start on this system: $installed"
    [ "$installed" = "secstant $version" ] || fail "the downloaded executable does not report secstant $version (got: $installed)"
    mv -f "$tmp/secstant" "$bin_dir/secstant"

    printf 'Installed %s at %s/secstant\n' "$installed" "$bin_dir"
    name="secstant"
    case ":$PATH:" in
        *":$bin_dir:"*) ;;
        *)
            printf "warning: %s is not on PATH, add it with: export PATH=%s:\"\$PATH\"\n" "$bin_dir" "$(shell_word "$bin_dir")" >&2
            name="$(shell_word "$bin_dir/secstant")"
            ;;
    esac
    echo "Next, run:"
    printf '  %s login          to sign in\n' "$name"
    printf '  %s mcp install    to set up MCP clients\n' "$name"
}

main "$@"
