#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_SRC_DIR="$ROOT_DIR/tools/nexus-tidy"
PLUGIN_OUT_DIR="$ROOT_DIR/target/nexus-tidy"
PLUGIN_SO="$PLUGIN_OUT_DIR/libnexus-tidy.so"

usage() {
    cat <<'EOF'
Usage: scripts/run-clang-tidy.sh [options] [file ...]

Options:
  --compdb <dir|file>   Explicit compile_commands.json path or directory
  --jobs <N>            Parallel worker count (default: nproc)
  --plugin-only         Run only custom nexus-* checks (faster architecture/guard pass)
  --checks <spec>       Override clang-tidy --checks=...
  --warnings-as-errors  Treat all enabled checks as errors
  --build-only          Build libnexus-tidy.so without running clang-tidy
  --changed             Check git-modified/untracked src/, plugins/ and desktop/src/ files
  --all                 Check src/, plugins/ and desktop/src/ entries in compile_commands.json
  -h, --help            Show this help
EOF
}

COMPDB=""
JOBS="$(nproc 2>/dev/null || echo 4)"
PLUGIN_ONLY=0
CHECKS_OVERRIDE=""
WERROR=0
BUILD_ONLY=0
MODE=""
FILES=()

while (( $# > 0 )); do
    case "$1" in
        --compdb) COMPDB="${2:?missing --compdb argument}"; shift 2 ;;
        --compdb=*) COMPDB="${1#*=}"; shift ;;
        --jobs) JOBS="${2:?missing --jobs argument}"; shift 2 ;;
        --jobs=*) JOBS="${1#*=}"; shift ;;
        --plugin-only) PLUGIN_ONLY=1; shift ;;
        --checks) CHECKS_OVERRIDE="${2:?missing --checks argument}"; shift 2 ;;
        --checks=*) CHECKS_OVERRIDE="${1#*=}"; shift ;;
        --warnings-as-errors) WERROR=1; shift ;;
        --build-only) BUILD_ONLY=1; shift ;;
        --changed) MODE="changed"; shift ;;
        --all) MODE="all"; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; FILES+=("$@"); break ;;
        -*) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        *) FILES+=("$1"); shift ;;
    esac
done

if ! command -v clang-tidy >/dev/null 2>&1; then
    printf 'FAIL: clang-tidy not found in PATH\n' >&2
    exit 127
fi

build_plugin() {
    mkdir -p "$PLUGIN_OUT_DIR"
    local need_build=0
    if [[ ! -f "$PLUGIN_SO" ]]; then
        need_build=1
    else
        for src in "$PLUGIN_SRC_DIR"/*.cpp "$PLUGIN_SRC_DIR"/*.hpp; do
            if [[ "$src" -nt "$PLUGIN_SO" ]]; then
                need_build=1
                break
            fi
        done
    fi
    if (( need_build == 0 )); then
        return 0
    fi
    local llvm_inc
    llvm_inc="$(llvm-config --includedir 2>/dev/null || echo /usr/include)"
    if [[ ! -f "$llvm_inc/clang-tidy/ClangTidyModule.h" && ! -f /usr/include/clang-tidy/ClangTidyModule.h ]]; then
        printf 'WARN: clang-tidy/ClangTidyModule.h not found under %s or /usr/include; skipping custom plugin build\n' "$llvm_inc" >&2
        return 1
    fi
    local cxx="${NEXUS_TIDY_CXX:-/usr/bin/clang++}"
    if [[ ! -x "$cxx" ]]; then
        cxx="$(command -v clang++)"
    fi
    printf 'Building %s ...\n' "$PLUGIN_SO" >&2
    "$cxx" -shared -fPIC -O2 -std=c++20 -fno-rtti -fno-exceptions \
        -I"$llvm_inc" \
        "$PLUGIN_SRC_DIR/nexus_tidy_module.cpp" \
        "$PLUGIN_SRC_DIR/architecture_checks.cpp" \
        "$PLUGIN_SRC_DIR/compiler_guard_checks.cpp" \
        -lclang-cpp -lLLVM \
        -o "$PLUGIN_SO"
}

PLUGIN_ARGS=()
if build_plugin; then
    PLUGIN_ARGS=(--load="$PLUGIN_SO")
elif (( PLUGIN_ONLY == 1 || BUILD_ONLY == 1 )); then
    printf 'FAIL: nexus-tidy plugin could not be built (missing clang-tidy dev headers?)\n' >&2
    exit 1
fi

if (( BUILD_ONLY == 1 )); then
    clang-tidy "${PLUGIN_ARGS[@]}" --list-checks --checks='-*,nexus-*'
    exit 0
fi

if [[ -z "$COMPDB" ]]; then
    COMPDB="$(python3 - "$ROOT_DIR/target/.last-result.json" <<'PYTHON'
import json, sys
from pathlib import Path
last = json.loads(Path(sys.argv[1]).read_text())["data"]
if last["status"] != "ok":
    raise SystemExit("mcpp build did not complete")
print(json.loads(Path(last["result"]).read_text())["data"]["compileDatabase"])
PYTHON
)"
fi
if [[ -d "$COMPDB" ]]; then
    COMPDB="$COMPDB/compile_commands.json"
fi
if [[ -z "$COMPDB" || ! -f "$COMPDB" ]]; then
    printf 'FAIL: compile_commands.json not found. Run `mcpp build` first or pass --compdb.\n' >&2
    exit 1
fi
COMPDB_DIR="$(cd "$(dirname "$COMPDB")" && pwd)"

if (( ${#FILES[@]} == 0 )); then
    if [[ "$MODE" == "changed" ]]; then
        mapfile -t FILES < <(
            git -C "$ROOT_DIR" status --porcelain --untracked-files=all -- src/ plugins/ desktop/src/ | \
                awk '$1 !~ /D/ {print $NF}' | \
                grep -E '^(src|plugins|desktop/src)/.*\.(cpp|cppm|cc|cxx)$' | \
                while IFS= read -r rel; do
                    [[ -f "$ROOT_DIR/$rel" ]] && printf '%s\n' "$ROOT_DIR/$rel"
                done || true
        )
        if (( ${#FILES[@]} == 0 )); then
            printf 'No modified C++ source files under src/, plugins/ or desktop/src/.\n'
            exit 0
        fi
    else
        mapfile -t FILES < <(python3 - "$COMPDB" "$ROOT_DIR" <<'PY'
import json, os, sys
compdb, root = sys.argv[1], os.path.realpath(sys.argv[2])
seen = set()
with open(compdb, encoding="utf-8") as fh:
    data = json.load(fh)
for entry in data:
    f = os.path.realpath(os.path.join(entry.get("directory", ""), entry["file"]))
    if f in seen or not os.path.isfile(f):
        continue
    out = entry.get("output")
    if out and not os.path.exists(os.path.join(entry.get("directory", ""), out)):
        continue
    args = entry.get("arguments") or []
    if any(a.startswith("@") and not os.path.isfile(a[1:]) for a in args):
        continue
    rel = os.path.relpath(f, root).replace("\\", "/")
    if rel.startswith(("src/", "plugins/", "desktop/src/")) and rel.endswith((".cpp", ".cppm", ".cc", ".cxx")):
        seen.add(f)
        print(f)
PY
        )
    fi
fi

TIDY_ARGS=(
    "${PLUGIN_ARGS[@]}"
    -p "$COMPDB_DIR"
    --extra-arg=-Xclang
    --extra-arg=-fno-validate-pch
)
if (( PLUGIN_ONLY == 1 )); then
    TIDY_ARGS+=(--checks='-*,nexus-*')
elif [[ -n "$CHECKS_OVERRIDE" ]]; then
    TIDY_ARGS+=(--checks="$CHECKS_OVERRIDE")
fi
if (( WERROR == 1 )); then
    TIDY_ARGS+=(--warnings-as-errors='*')
fi

if (( ${#FILES[@]} == 0 )); then
    printf 'FAIL: no C++ source files matched in %s\n' "$COMPDB" >&2
    exit 1
fi

printf 'Running clang-tidy (%s jobs) on %d files using %s\n' "$JOBS" "${#FILES[@]}" "$COMPDB" >&2
printf '%s\0' "${FILES[@]}" | xargs -0 -n 16 -P "$JOBS" clang-tidy "${TIDY_ARGS[@]}"
