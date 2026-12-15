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

verify_binary() {
    local bin="$1"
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
        local help_out
        help_out="$(LLVM_PROFILE_FILE=/dev/null MIMALLOC_SHOW_STATS=1 "$bin" --help 2>&1)"
        grep -q 'usage: nexus' <<< "$help_out" || {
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

        local cfg="$ROOT/docs/configuration/examples/socks5.kdl"
        if [ -f "$cfg" ]; then
            local check_out
            check_out="$(LLVM_PROFILE_FILE=/dev/null "$bin" check --config "$cfg")"
            grep -q 'configuration valid' <<< "$check_out" || {
                echo "FAIL: nexus check failed on $cfg" >&2
                return 1
            }
            echo "  nexus check socks5.kdl: PASS"
        fi
        LLVM_PROFILE_FILE=/dev/null "$bin" generate uuid >/dev/null
        echo "  nexus generate uuid: PASS"
    else
        echo "  (skipping live execution check for cross-arch $ARCH on $HOST_ARCH host)"
    fi
}

prepare_client_only_musl_pkg() {
    local root_dir="$1"
    local stage_base="$2"
    local client_only="${3:-1}"
    local features="${4:-}"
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

    if [ "$client_only" -eq 1 ]; then
        awk '
            BEGIN { sec = ""; in_nexus = 0; replaced = 0 }
            /^\[/ {
                if (in_nexus) exit 43
                sec = $0
            }
            sec == "[dependencies]" && /^nexus = \{/ {
                print "nexus = { path = \"../..\", default-features = false, features = [\"profile-client-only\"] }"
                replaced++
                if ($0 !~ /\] \}[[:space:]]*$/) in_nexus = 1
                next
            }
            in_nexus {
                if (/^\] \}[[:space:]]*$/) in_nexus = 0
                next
            }
            { print }
            END {
                if (in_nexus) exit 43
                if (replaced != 1) exit 42
            }
        ' "$src_pkg/mcpp.toml" > "$stage_pkg/mcpp.toml" || {
            echo "error: failed to rewrite [dependencies].nexus in $src_pkg/mcpp.toml" >&2
            return 1
        }
    else
        cp "$src_pkg/mcpp.toml" "$stage_pkg/mcpp.toml" || return 1
    fi
    # profile-client-only enables snell (argon2), srs (zlib), and tls-certificate-compression
    # (zlib/brotli/zstd), so it resolves the same pinned packages as the full Linux musl profile.
    # When io-uring is omitted (e.g. Android --no-io-uring), strip only the optional liburing entry
    # so the staged build remains strictly --locked against the other 15 pinned packages.
    if [[ ",$features," == *",io-uring,"* ]]; then
        cp "$src_pkg/mcpp.lock" "$stage_pkg/mcpp.lock" || {
            echo "error: failed to copy $src_pkg/mcpp.lock to $stage_pkg/mcpp.lock" >&2
            return 1
        }
    else
        awk '
            /^\[package\."liburing"\]/ { skip = 1; next }
            /^\[/ { skip = 0 }
            !skip { print }
        ' "$src_pkg/mcpp.lock" > "$stage_pkg/mcpp.lock" || {
            echo "error: failed to filter optional liburing from $src_pkg/mcpp.lock" >&2
            return 1
        }
    fi
}

bootstrap_host_mcpp_cache() {
    local host_home="$1"
    local mcpp_reg="$host_home/registry"
    local xpkg_cache="$host_home/musl-xpkgs"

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
        local boot_flags=()
        [ "${OFFLINE:-0}" -eq 1 ] && boot_flags+=(--offline)
        (cd "$boot_dir" && MCPP_HOME="$host_home" mcpp "${boot_flags[@]}" build --sysroot glibc@system boot >/dev/null)
        rm -rf "$boot_dir"
    fi

    local lock_stamp
    local expected_pkgs=(
        mcpplibs-x-argon2 mcpplibs-x-beman-inplace-vector mcpplibs-x-blake3
        mcpplibs-x-boringssl-crypto mcpplibs-x-brotli mcpplibs-x-capy
        mcpplibs-x-corosio mcpplibs-x-glaze-kdl mcpplibs-x-liburing
        mcpplibs-x-mimalloc mcpplibs-x-proxy mcpplibs-x-nghttp2
        mcpplibs-x-nghttp3 mcpplibs-x-ngtcp2 mcpplibs-x-zlib mcpplibs-x-zstd
    )
    lock_stamp="$(sha256sum "$ROOT/mcpp/linux-musl-mimalloc/mcpp.lock" "$ROOT"/3rdparty/mcpp-index/pkgs/*/*.lua "$ROOT"/3rdparty/patches/*/*.patch | awk '{print $1}' | sha256sum | awk '{print $1}')"
    local missing=0 pkg
    if [ ! -f "$xpkg_cache/.lock-stamp" ] || [ "$(cat "$xpkg_cache/.lock-stamp")" != "$lock_stamp" ]; then
        missing=1
    else
        for pkg in "${expected_pkgs[@]}"; do
            if [ ! -d "$xpkg_cache/.mcpp/.xlings/data/xpkgs/$pkg" ]; then
                missing=1
                break
            fi
        done
    fi

    if [ "$missing" -eq 1 ]; then
        echo "==> Fetching pinned upstream source packages into $xpkg_cache..."
        local stage_dir
        stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/nexus-musl-fetch.XXXXXX")"
        _cleanup_dirs+=("$stage_dir")
        tar -C "$ROOT" \
            --exclude='./target' \
            --exclude='./mcpp/*/target' --exclude='./mcpp/*/.mcpp' --exclude='./tests/*/target' \
            --exclude='./src/target' --exclude='./src/*/*/target' --exclude='./src/*/target' --exclude='./3rdparty/*/target' --exclude='./.git' \
            --exclude='./android' --exclude='./apple' --exclude='./desktop' \
            --exclude='./web' --exclude='./.mcpp' --exclude='__pycache__' \
            -cf - . | tar -C "$stage_dir" -xf -
        local rdir="$stage_dir/mcpp/linux-musl-mimalloc/.mcpp/.xlings/data/runtimedir"
        mkdir -p "$rdir"
        if [ -d "$ROOT/.mcpp/.xlings/data/runtimedir" ]; then
            cp "$ROOT/.mcpp/.xlings/data/runtimedir"/*.tar.gz \
               "$ROOT/.mcpp/.xlings/data/runtimedir"/*.tar.xz "$rdir/" 2>/dev/null || true
        fi
        if [ -d "$xpkg_cache/.mcpp/.xlings/data/runtimedir" ]; then
            cp "$xpkg_cache/.mcpp/.xlings/data/runtimedir"/*.tar.gz \
               "$xpkg_cache/.mcpp/.xlings/data/runtimedir"/*.tar.xz "$rdir/" 2>/dev/null || true
        fi
        (
            cd "$stage_dir/mcpp/linux-musl-mimalloc"
            local fetch_flags=(--locked)
            [ "${OFFLINE:-0}" -eq 1 ] && fetch_flags=(--offline "${fetch_flags[@]}")
            MCPP_HOME="$host_home" mcpp "${fetch_flags[@]}" fetch --profile "$PROFILE" --features io-uring
        )
        rm -rf "$xpkg_cache/.mcpp" "$xpkg_cache/.lock-stamp"
        mkdir -p "$xpkg_cache"
        cp -a "$stage_dir/mcpp/linux-musl-mimalloc/.mcpp" "$xpkg_cache/.mcpp"
        printf '%s\n' "$lock_stamp" > "$xpkg_cache/.lock-stamp"
        rm -rf "$stage_dir"
    fi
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

    local stage1_profile="$PROFILE"
    if [ "$PROFILE" = "release" ] || [ "$PROFILE" = "size" ]; then
        stage1_profile="pgo-gen"
    fi

    echo "==> [PGO 1/3] Building instrumented Stage 1 binary ($stage1_profile) via build.mcpp..."
    bash "$script_path" "${common_args[@]}" --profile "$stage1_profile" \
        --pgo-generate "$profraw_dir" --no-verify --out "$stage1_bin"

    echo "==> [PGO 2/3] Running loopback training workload (SOCKS5, HTTP, SS-2022, Hy2)..."
    local train_args=("$stage1_bin" --profraw-dir "$profraw_dir")
    [ "$CLIENT_ONLY" -eq 1 ] && train_args+=(--client-only)
    python3 "$ROOT/scripts/pgo-train-loopback.py" "${train_args[@]}"

    local profraw_files=()
    local f
    for f in "$profraw_dir"/*.profraw; do
        [ -s "$f" ] && profraw_files+=("$f")
    done
    if [ "${#profraw_files[@]}" -eq 0 ]; then
        echo "error: PGO training produced zero non-empty .profraw files in $profraw_dir" >&2
        exit 1
    fi
    echo "==> Merging ${#profraw_files[@]} .profraw file(s) with $profdata_bin..."
    "$profdata_bin" merge -output="$merged_profdata" "${profraw_files[@]}"
    ls -lh "$merged_profdata"

    echo "==> [PGO 3/3] Building Stage 2 PGO-optimized ($PROFILE + LTO) binary..."
    local stage2_args=("${common_args[@]}" --profile "$PROFILE" --pgo-use "$merged_profdata" --out "$OUT_BIN")
    [ "$VERIFY" -eq 0 ] && stage2_args+=(--no-verify)
    bash "$script_path" "${stage2_args[@]}"
}
