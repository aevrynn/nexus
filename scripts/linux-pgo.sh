#!/usr/bin/env bash
find_llvm_profdata() {
    local host_home="${MCPP_HOME:-$HOME/.mcpp}"
    local managed="$host_home/registry/data/xpkgs/xim-x-llvm/23.1.6/bin/llvm-profdata"
    if [ -x "$managed" ]; then
        printf '%s\n' "$managed"
        return 0
    fi
    if command -v llvm-profdata >/dev/null 2>&1; then
        command -v llvm-profdata
        return 0
    fi
    return 1
}

run_pgo_pipeline() {
    local script_path="$1"
    if [ "$ARCH" != "$HOST_ARCH" ]; then
        echo "error: --pgo training requires target arch ($ARCH) to match host arch ($HOST_ARCH)" >&2
        exit 2
    fi
    command -v python3 >/dev/null 2>&1 || {
        echo "error: --pgo requires python3 for the self-contained loopback training workload" >&2
        exit 1
    }
    if [ "$CLIENT_ONLY" -eq 0 ]; then
        command -v openssl >/dev/null 2>&1 || {
            echo "error: --pgo requires openssl to generate an ephemeral localhost TLS cert for Hysteria2 training" >&2
            exit 1
        }
    fi
    local fetch_flags=(--locked)
    if ((OFFLINE)); then fetch_flags+=(--offline); fi
    (cd "$ROOT/mcpp/linux-glibc" && mcpp "${fetch_flags[@]}" fetch --features "$BUILD_FEATURES")
    local profdata_bin
    profdata_bin="$(find_llvm_profdata)" || {
        echo "error: llvm-profdata not found (install llvm@23.1.6 via mcpp or llvm-profdata in PATH)" >&2
        exit 1
    }

    local pgo_work
    pgo_work="$(mktemp -d "${TMPDIR:-/tmp}/nexus-pgo.XXXXXX")"
    _cleanup_dirs+=("$pgo_work")
    local profraw_dir="$pgo_work/profraw"
    local stage1_bin="$pgo_work/nexus-pgo-gen"
    local merged_profdata="$pgo_work/merged.profdata"
    mkdir -p "$profraw_dir"

    local common_args=(--arch "$ARCH")
    [ -n "$FEATURES" ] && common_args+=(--features "$FEATURES")
    [ "$CLIENT_ONLY" -eq 1 ] && common_args+=(--client-only)
    [ "$OFFLINE" -eq 1 ] && common_args+=(--offline)

    local server="${NEXUS_PGO_SERVER:-}"
    if [ -n "${NEXUS_PGO_STAGE1_DIR:-}" ]; then
        # Both instrumented binaries come from the same workflow run and architecture.
        stage1_bin="$NEXUS_PGO_STAGE1_DIR/nxd"
        if [ "$CLIENT_ONLY" -eq 1 ]; then
            server="$stage1_bin"
            stage1_bin="$NEXUS_PGO_STAGE1_DIR/nxp"
        fi
    else
        echo "==> [PGO 1/3] Building instrumented binary (pgo-gen) via build.mcpp..."
        bash "$script_path" "${common_args[@]}" \
            --pgo-generate "$profraw_dir" --no-verify --out "$stage1_bin"
    fi
    echo "==> [PGO 2/3] Training on local TCP, UDP, DNS, TLS and QUIC traffic..."
    local train_args=("$stage1_bin")
    [ "$CLIENT_ONLY" -eq 1 ] && train_args+=(--client-only)
    [ -n "$server" ] && train_args+=(--server-binary "$server")
    if [ "${NEXUS_PGO_DUAL_BACKEND:-0}" = 1 ]; then
        local backend
        for backend in epoll io_uring; do
            NEXUS_IO_BACKEND="$backend" python3 "$ROOT/scripts/pgo-train-loopback.py" "${train_args[@]}" \
                --profraw-dir "$profraw_dir/$backend" --require-backend "$backend"
        done
        python3 "$ROOT/scripts/pgo_profiles.py" "$profdata_bin" "$profraw_dir" "$merged_profdata" --dual-backend
    else
        python3 "$ROOT/scripts/pgo-train-loopback.py" "${train_args[@]}" --profraw-dir "$profraw_dir"
        python3 "$ROOT/scripts/pgo_profiles.py" "$profdata_bin" "$profraw_dir" "$merged_profdata"
    fi

    echo "==> [PGO 3/3] Building release binary (-Oz + LTO + PGO)..."
    local stage2_args=("${common_args[@]}" --pgo-use "$merged_profdata" --out "$OUT_BIN")
    [ "$VERIFY" -eq 0 ] && stage2_args+=(--no-verify)
    bash "$script_path" "${stage2_args[@]}"
}
