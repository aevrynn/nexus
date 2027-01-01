#!/usr/bin/env bash
set -euo pipefail

if ! command -v rg >/dev/null 2>&1; then
    printf 'FAIL: ripgrep (rg) is required\n' >&2
    exit 127
fi

# Explicit, reviewed exceptions are listed here and in docs/development/file-sizes.md.
exception_reason() {
    case "$1" in
        *) return 1 ;;
    esac
}
failed=0
checked=0

list_file="$(mktemp "${TMPDIR:-/tmp}/check-source-lines.XXXXXX")"
trap 'rm -f "$list_file"' EXIT

rg_rc=0
rg --files --hidden -0 \
    -g '!.git/**' -g '!target/**' \
    -g '!3rdparty/vendor/**' -g '!docs/**' \
    -g '!web/node_modules/**' -g '!web/dist/**' \
    -g '!android/**/build/**' -g '!apple/.build/**' \
    -g '*.c' -g '*.cc' -g '*.cpp' -g '*.cxx' -g '*.h' -g '*.hpp' \
    -g '*.inc' -g '*.hxx' -g '*.ixx' -g '*.cppm' -g '*.mcpp' -g '*.lua' -g '*.py' -g '*.sh' \
    -g '*.kt' -g '*.swift' -g '*.slint' -g '*.ts' -g '*.tsx' \
    -g '!3rdparty/modules/ngtcp2.cppm' -g '!3rdparty/modules/nghttp3.cppm' > "$list_file" || rg_rc=$?
if (( rg_rc != 0 )); then
    printf 'FAIL: rg file enumeration failed (exit %s)\n' "$rg_rc" >&2
    exit "$rg_rc"
fi

while IFS= read -r -d '' path; do
    checked=$((checked + 1))
    lines=$(awk 'END { print NR }' "$path")
    if (( lines > 500 )); then
        if reason="$(exception_reason "$path")"; then
            printf 'EXEMPT %s: %s lines (%s)\n' "$path" "$lines" "$reason"
        else
            printf 'FAIL %s: %s lines (maximum 500)\n' "$path" "$lines" >&2
            failed=1
        fi
    elif (( lines > 300 )); then
        printf 'REVIEW %s: %s lines (target 300)\n' "$path" "$lines"
    fi
done < "$list_file"

if (( checked == 0 )); then
    printf 'FAIL: checked 0 source files\n' >&2
    exit 1
fi

printf 'Checked %s hand-written source files.\n' "$checked"
exit "$failed"
