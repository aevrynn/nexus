#!/usr/bin/env bash
# Install completions for the combined CLI.
set -euo pipefail

src="$(cd "$(dirname "$0")" && pwd)"
[[ "$1" == nxd ]] || { echo "unknown completion command: $1" >&2; exit 2; }

install_completion() {
    local input="$1" output="$2"
    install -Dm0644 "$src/$input" "$output"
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
