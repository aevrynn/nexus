#!/usr/bin/env bash
# Hash tracked paths, modes and contents. The workflow and tool pins are inputs.
# Unknown files invalidate the binary. Standalone UI trees and docs cannot affect it.
set -euo pipefail
cd "$(dirname "$0")/.."
digest=(sha256sum)
if [[ "$(uname -s)" == Darwin ]]; then digest=(shasum -a 256); fi
git ls-files --stage -z -- . ':!desktop' ':!android' ':!apple' ':!docs' ':!tests' \
    ':!packaging' ':!web' ':!README.md' ':!CHANGELOG.md' ':!CONTRIBUTING.md' \
    | "${digest[@]}" | cut -d' ' -f1
