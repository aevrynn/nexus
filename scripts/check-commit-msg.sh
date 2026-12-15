#!/usr/bin/env bash
set -euo pipefail

# Validate commit subject against docs/development/commit-convention.md:
#   <scope>: <concise imperative summary>
#   <scope1>,<scope2>: <concise imperative summary>
#
# Usage:
#   scripts/check-commit-msg.sh                      # checks HEAD
#   scripts/check-commit-msg.sh --ref <git-ref>      # checks commit at <git-ref>
#   scripts/check-commit-msg.sh --subject "<text>"   # checks literal subject
#   scripts/check-commit-msg.sh <commit-msg-file>    # git commit-msg hook mode

usage() {
    printf 'Usage: %s [--ref <git-ref> | --subject <text> | <commit-msg-file>]\n' "$0" >&2
    exit 2
}

is_valid_scope() {
    case "$1" in
        tls|quic|net-core|protocols|relay|dns|tun|platform|config|provider|control|tools|desktop|android|apple|web|gui|packaging|ci|docs|tests)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

is_forbidden_type() {
    case "$1" in
        feat|fix|chore|refactor|perf|test|ui|build|style|revert)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

subject=""
case "${1:-}" in
    "")
        subject="$(git show -s --format=%s HEAD)"
        ;;
    --ref)
        [[ $# -eq 2 ]] || usage
        subject="$(git show -s --format=%s "$2")"
        ;;
    --subject)
        [[ $# -eq 2 ]] || usage
        subject="$2"
        ;;
    -h|--help)
        usage
        ;;
    *)
        [[ $# -eq 1 && -f "$1" ]] || usage
        subject="$(grep -Ev '^[[:space:]]*(#|$)' "$1" | head -n 1 || true)"
        ;;
esac

if [[ -z "$subject" ]]; then
    printf 'FAIL: commit subject is empty\n' >&2
    exit 1
fi

re_merge='^Merge '
if [[ "$subject" =~ $re_merge ]]; then
    printf 'SKIP: merge commit (%s)\n' "$subject"
    exit 0
fi

len=${#subject}
if (( len > 80 )); then
    printf 'FAIL: commit subject is %d chars (hard max 80): %s\n' "$len" "$subject" >&2
    exit 1
fi

if [[ "$subject" == *"." ]]; then
    printf 'FAIL: commit subject must not end with a period: %s\n' "$subject" >&2
    exit 1
fi

re_cc='^[A-Za-z0-9_-]+\([^)]*\):'
if [[ "$subject" =~ $re_cc ]]; then
    printf 'FAIL: Conventional Commits type(scope) syntax is forbidden; use "<scope>: <summary>": %s\n' "$subject" >&2
    exit 1
fi

re_valid='^([a-z0-9-]+)(,([a-z0-9-]+))?: ([^[:space:]].*)$'
if [[ ! "$subject" =~ $re_valid ]]; then
    printf 'FAIL: commit subject must match "<scope>: <summary>" (or "<scope1>,<scope2>: <summary>"): %s\n' "$subject" >&2
    exit 1
fi

scope1="${BASH_REMATCH[1]}"
scope2="${BASH_REMATCH[3]}"

for scope in "$scope1" ${scope2:+"$scope2"}; do
    if is_forbidden_type "$scope"; then
        printf 'FAIL: generic type prefix "%s" is forbidden; use a subsystem scope from docs/development/commit-convention.md: %s\n' "$scope" "$subject" >&2
        exit 1
    fi
    if ! is_valid_scope "$scope"; then
        printf 'FAIL: unknown scope "%s" (see docs/development/commit-convention.md): %s\n' "$scope" "$subject" >&2
        exit 1
    fi
done

if [[ -n "$scope2" && "$scope1" == "$scope2" ]]; then
    printf 'FAIL: duplicate scope "%s": %s\n' "$scope1" "$subject" >&2
    exit 1
fi

if (( len > 72 )); then
    printf 'WARN: commit subject is %d chars (recommended <= 72): %s\n' "$len" "$subject" >&2
fi

printf 'OK: %s\n' "$subject"
