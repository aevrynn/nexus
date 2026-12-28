#!/usr/bin/env bash
# Install standalone completions from the same definitions as the combined CLI.
set -euo pipefail

src="$(cd "$(dirname "$0")" && pwd)"
case "$1" in
    nxd) role=runtime ;;
    nxc) role=tools ;;
    *) echo "unknown completion command: $1" >&2; exit 2 ;;
esac

install_completion() {
    local input="$1" output="$2"
    mkdir -p "$(dirname "$output")"
    awk -v role="$role" '
        /^[[:space:]]*# @nexus (runtime|tools|both)$/ {
            skip = ($3 != "both" && $3 != role)
            next
        }
        skip { next }
        role == "tools" { gsub(/nxd/, "nxc") }
        { print }
    ' "$src/$input" > "$output"
    chmod 0644 "$output"
}

if [[ "${3:-}" == --archive ]]; then
    install_completion nxd.bash "$2/$1.bash"
    install_completion _nxd "$2/_$1"
    install_completion nxd.fish "$2/$1.fish"
else
    install_completion nxd.bash "$2/bash-completion/completions/$1"
    install_completion _nxd "$2/zsh/site-functions/_$1"
    install_completion nxd.fish "$2/fish/vendor_completions.d/$1.fish"
fi
