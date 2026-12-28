#!/usr/bin/env bash
# Shared helper functions sourced by scripts/build-linux-musl-mimalloc.sh.

normalize_arch() {
    case "$1" in
        x86_64|amd64) printf '%s\n' "x86_64" ;;
        aarch64|arm64) printf '%s\n' "aarch64" ;;
        *) return 1 ;;
    esac
}

resolve_abs_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

verify_outputs() {
    if [ "$VERIFY" -eq 0 ]; then return 0; fi
    if (( TOOLS_ONLY )); then verify_binary "$OUT_BIN" tools; return; fi
    verify_binary "$OUT_BIN"
    if [ -n "$TOOLS_OUT" ]; then verify_binary "$TOOLS_OUT" tools; fi
}

verify_binary() {
    local bin="$1" role="${2:-runtime}"
    echo "==> Verifying static Linux musl + mimalloc binary: $bin"
    ls -lh "$bin"

    local file_out
    file_out="$(file "$bin")"
    echo "  file: $file_out"
    grep -q 'statically linked' <<< "$file_out" || {
        echo "FAIL: binary is not statically linked" >&2
        return 1
    }

    local phdrs
    phdrs="$(LC_ALL=C readelf -lW "$bin")"
    if grep -q 'INTERP' <<< "$phdrs"; then
        echo "FAIL: static binary must not contain PT_INTERP" >&2
        return 1
    fi
    grep -q 'GNU_RELRO' <<< "$phdrs" || {
        echo "FAIL: binary missing GNU_RELRO" >&2
        return 1
    }
    local stack_line stack_memsiz stack_flg
    stack_line="$(awk '$1 == "GNU_STACK" { print; exit }' <<< "$phdrs")"
    [ -n "$stack_line" ] || { echo "FAIL: missing GNU_STACK header" >&2; return 1; }
    stack_memsiz="$(awk '{ print $6 }' <<< "$stack_line")"
    stack_flg="$(awk '{ print $7 }' <<< "$stack_line")"
    echo "  GNU_STACK: MemSiz=$stack_memsiz Flg=$stack_flg"
    if [ "$stack_flg" != "RW" ]; then
        echo "FAIL: GNU_STACK must be non-executable (RW), got '$stack_flg'" >&2
        return 1
    fi
    if [ "$((stack_memsiz))" -lt 2097152 ]; then
        echo "FAIL: GNU_STACK MemSiz ($stack_memsiz) < 0x200000 (2 MiB)" >&2
        return 1
    fi

    if [ "$ARCH" = "$HOST_ARCH" ]; then
        local help_out name="$PROGRAM"
        if [[ "$role" == tools ]]; then name=nxc; fi
        help_out="$(LLVM_PROFILE_FILE=/dev/null MIMALLOC_SHOW_STATS=1 "$bin" --help 2>&1)"
        grep -q "usage: $name " <<< "$help_out" || {
            echo "FAIL: --help output missing usage banner" >&2
            return 1
        }
        grep -q 'arenas' <<< "$help_out" || {
            echo "FAIL: MIMALLOC_SHOW_STATS=1 did not report mimalloc heap stats" >&2
            return 1
        }
        echo "  MIMALLOC_SHOW_STATS=1 --help: PASS (mimalloc stats confirmed)"

        local ver_out
        ver_out="$(LLVM_PROFILE_FILE=/dev/null "$bin" --version --json)"
        echo "  --version: $ver_out"

        if [ "$role" = tools ]; then
            if ! grep -q '"management"' <<< "$ver_out" || ! grep -q '^  workspace$' <<< "$help_out" ||
                grep -Eq '^  (run|check)$' <<< "$help_out"; then
                echo "FAIL: invalid nxc command table" >&2
                return 1
            fi
            LLVM_PROFILE_FILE=/dev/null "$bin" generate uuid >/dev/null
            echo "  standalone management commands: PASS"
            return 0
        fi

        local cfg="$ROOT/docs/configuration/examples/socks5.kdl"
        if [ -f "$cfg" ]; then
            local check_out
            check_out="$(LLVM_PROFILE_FILE=/dev/null "$bin" check --config "$cfg")"
            grep -q 'configuration valid' <<< "$check_out" || {
                echo "FAIL: nxd check failed on $cfg" >&2
                return 1
            }
            echo "  nxd check socks5.kdl: PASS"
        fi
        grep -q '"runtime-only"' <<< "$ver_out" || { echo "FAIL: runtime-only entry missing" >&2; return 1; }
        local commands
        commands="$(awk '/^commands:$/ {in_commands=1;next} /^Use nx[dp] / {exit} in_commands && /^  [a-z]/ {print $1}' <<< "$help_out")"
        if [[ "$commands" != $'run\ncheck\nversion' ]]; then
            echo "FAIL: unexpected runtime commands: $commands" >&2
            return 1
        fi
        echo "  runtime commands: PASS"
    else
        echo "  (skipping live execution check for cross-arch $ARCH on $HOST_ARCH host)"
    fi
}

prepare_epoll_musl_pkg() {
    local root_dir="$1"
    local stage_base="$2"
    local stage_root="$stage_base/work"
    local stage_pkg="$stage_root/mcpp/linux-musl-mimalloc"
    local src_pkg="$root_dir/mcpp/linux-musl-mimalloc"

    mkdir -p "$stage_root/mcpp" "$stage_pkg" || return 1
    local entry bn
    for entry in "$root_dir"/*; do
        [ -e "$entry" ] || continue
        bn="$(basename "$entry")"
        case "$bn" in mcpp|target) continue ;; esac
        ln -s "$entry" "$stage_root/$bn" || return 1
    done
    [ -f "$root_dir/mcpp/pgo-plugin/mcpp.toml" ] || {
        echo "error: missing $root_dir/mcpp/pgo-plugin/mcpp.toml" >&2
        return 1
    }
    ln -s "$root_dir/mcpp/pgo-plugin" "$stage_root/mcpp/pgo-plugin" || return 1
    cp -a "$src_pkg/mimalloc-dep" "$stage_pkg/mimalloc-dep" || return 1
    rm -rf "$stage_pkg/mimalloc-dep/target" || return 1
    cp "$src_pkg/build.mcpp" "$stage_pkg/build.mcpp" || return 1
    if [ -d "$src_pkg/.mcpp" ]; then
        cp -a "$src_pkg/.mcpp" "$stage_pkg/.mcpp" || return 1
    fi

    cp "$src_pkg/mcpp.toml" "$stage_pkg/mcpp.toml" || return 1
    # The epoll-only graph omits liburing. Keep all other package pins intact.
    awk '
        /^\[package\."liburing"\]/ { skip = 1; next }
        /^\[/ { skip = 0 }
        !skip { print }
    ' "$src_pkg/mcpp.lock" > "$stage_pkg/mcpp.lock" || {
        echo "error: failed to filter optional liburing from $src_pkg/mcpp.lock" >&2
        return 1
    }
}

bootstrap_host_mcpp_cache() {
    local host_home="$1"
    local mcpp_reg="$host_home/registry"

    if [ ! -d "$mcpp_reg/data/xpkgs/xim-x-llvm/23.1.6" ] || [ ! -d "$mcpp_reg/data/xpkgs/xim-x-ninja" ]; then
        if [ "${OFFLINE:-0}" -eq 1 ]; then
            echo "error: --offline requested, but managed llvm@23.1.6 or ninja cache is missing under $mcpp_reg" >&2
            return 1
        fi
        echo "==> Bootstrapping managed llvm@23.1.6 and ninja into $mcpp_reg..."
        local boot_dir
        boot_dir="$(mktemp -d "${TMPDIR:-/tmp}/nexus-mcpp-boot.XXXXXX")"
        _cleanup_dirs+=("$boot_dir")
        mkdir -p "$boot_dir/src"
        cat > "$boot_dir/mcpp.toml" <<'EOF'
[package]
name = "nexus-bootstrap"
version = "0.1.0"
standard = "c++26"
[toolchain]
default = "llvm@23.1.6"
[build]
sources = []
[targets.boot]
kind = "bin"
main = "src/main.c"
EOF
        printf 'int main(void) { return 0; }\n' > "$boot_dir/src/main.c"
        (cd "$boot_dir" && MCPP_HOME="$host_home" mcpp build --sysroot glibc@system boot >/dev/null)
        rm -rf "$boot_dir"
    fi

    # Resolve the union of both builds once on the host. The container consumes
    # the populated package directory offline, including local index overrides.
    local fetch_flags=(--locked)
    if [ "${OFFLINE:-0}" -eq 1 ]; then fetch_flags+=(--offline); fi
    (
        cd "$ROOT/mcpp/linux-musl-mimalloc"
        MCPP_HOME="$host_home" mcpp "${fetch_flags[@]}" fetch --profile "$PROFILE" --features split-tools,io-uring
    )
}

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
    if [ "$MODE" = "container" ]; then
        bootstrap_host_mcpp_cache "${MCPP_HOME:-$HOME/.mcpp}"
    fi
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

    local common_args=(--arch "$ARCH" --engine "$ENGINE" --image "$IMAGE")
    [ "$MODE" = "native" ] && common_args+=(--native) || common_args+=(--container)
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
