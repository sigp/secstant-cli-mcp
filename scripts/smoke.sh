#!/bin/sh
set -eu

fail() {
    echo "error: $*" >&2
    exit 1
}

[ $# -eq 2 ] || fail "usage: smoke.sh <secstant executable> <expected version>"
bin="$1"
expected="secstant $2"

actual="$("$bin" --version)" || fail "$bin --version failed"
[ "$actual" = "$expected" ] || fail "$bin --version printed '$actual', expected '$expected'"

home="$(mktemp -d)"
trap 'rm -rf "$home"' EXIT
tools="$(
    printf '%s\n' \
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
        '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' |
        HOME="$home" SECSTANT_CREDENTIALS_STORE=file "$bin" mcp 2>/dev/null
)" || fail "$bin mcp failed"

for tool in secstant_account secstant_estimate_create secstant_estimate_get secstant_estimate_cancel secstant_scan_start secstant_scan_list secstant_scan_get secstant_scan_requote secstant_wait; do
    case "$tools" in
        *"\"name\":\"$tool\""*) ;;
        *) fail "$bin mcp does not list the tool $tool" ;;
    esac
done

echo "$actual starts and its MCP server lists 9 tools"
