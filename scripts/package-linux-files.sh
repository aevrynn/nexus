#!/usr/bin/env bash
# Keep package names inside the temporary staging and output directories.
check_linux_package_names() {
    local part
    for part in "$@"; do
        if [[ -z "$part" || "$part" == */* || "$part" == *[[:space:]]* || "$part" == *%* ]]; then
            echo "error: invalid Linux package version, release or architecture: $part" >&2
            return 2
        fi
    done
}

# Shared by the Linux release packagers and source PKGBUILD. Inspect the target
# without running it, including when cross-packaging aarch64 on x86_64.
check_linux_elf_header() {
    local bin="$1" arch="$2" kind="$3" machine type hdr
    case "$arch" in
        amd64|x86_64) machine='Advanced Micro Devices X86-64' ;;
        arm64|aarch64) machine='AArch64' ;;
        *) echo "error: unsupported ELF architecture $arch" >&2; return 1 ;;
    esac
    case "$kind" in
        exec) type='(EXEC|DYN)' ;;
        dso|pie) type='DYN' ;;
        *) return 1 ;;
    esac
    hdr="$(LC_ALL=C readelf -Wh "$bin")" || return 1
    if grep -q '^File:' <<< "$hdr" ||
       ! grep -Eq 'Class:[[:space:]]+ELF64$' <<< "$hdr" ||
       ! grep -Eq 'Data:.*little endian$' <<< "$hdr" ||
       ! grep -Eq "Type:[[:space:]]+$type([[:space:]]|$)" <<< "$hdr" ||
       ! grep -Eq "Machine:[[:space:]]+$machine([[:space:]]|$)" <<< "$hdr"; then
        echo "error: expected standalone little-endian ELF64 $kind for $arch in $bin" >&2
        return 1
    fi
}

# Record the effective dependency floor for local builds on newer distributions.
# Published binaries must still work with the Ubuntu 24.04 glibc baseline.
check_linux_core_elf() {
    LINUX_GLIBC_MIN=2.39
    LINUX_NEEDS_LIBGCC=0
    _check_linux_payload "$1" "$2" pie
}

_check_linux_payload() {
    local bin="$1" arch="$2" kind="$3" loader elf dep
    check_linux_elf_header "$bin" "$arch" "$kind" || return 1
    case "$arch" in
        amd64|x86_64) loader=/lib64/ld-linux-x86-64.so.2 ;;
        arm64|aarch64) loader=/lib/ld-linux-aarch64.so.1 ;;
    esac
    elf="$(LC_ALL=C readelf -W -l -d -V --dyn-syms "$bin")" || return 1
    if [[ "$kind" == pie ]]; then
        if ! grep -Fq "Requesting program interpreter: $loader]" <<< "$elf" ||
           ! grep -Eq 'FLAGS_1.*PIE' <<< "$elf" ||
           ! grep -Eq '\(NEEDED\).*\[libc\.so\.6\]' <<< "$elf"; then
            echo "error: $bin must be PIE and link dynamically to glibc via $loader" >&2
            return 1
        fi
    elif grep -Eq 'Requesting program interpreter:|FLAGS_1.*PIE' <<< "$elf"; then
        echo "error: $bin must be a shared module" >&2
        return 1
    fi
    if ! grep -Eq 'GNU_STACK.*[[:space:]]RW[[:space:]]' <<< "$elf" ||
       ! grep -q 'GNU_RELRO' <<< "$elf" ||
       ! grep -Eq '\(FLAGS\).*BIND_NOW|FLAGS_1.*NOW' <<< "$elf" ||
       ! grep -q '__stack_chk_fail' <<< "$elf"; then
        echo "error: $bin requires full RELRO, stack protection and a non-executable stack" >&2
        return 1
    fi

    while IFS= read -r dep; do
        case "$dep" in
            libc.so.6|libm.so.6|libpthread.so.0|libdl.so.2|librt.so.1|"${loader##*/}") ;;
            libgcc_s.so.1) LINUX_NEEDS_LIBGCC=1 ;;
            *) echo "error: undeclared runtime dependency $dep in $bin" >&2; return 1 ;;
        esac
    done < <(sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p' <<< "$elf")

    LINUX_GLIBC_MIN="$(
        {
            echo "$LINUX_GLIBC_MIN"
            sed -n 's/.*Name: GLIBC_\([0-9.][0-9.]*\).*/\1/p' <<< "$elf"
        } | sort -V | tail -n 1
    )"
    if [[ "${CI:-}" == true && "$LINUX_GLIBC_MIN" != 2.39 ]]; then
        echo "error: $bin requires glibc $LINUX_GLIBC_MIN, above the 2.39 release baseline" >&2
        return 1
    fi
}

# The modules import internal C++ symbols from the specific host executable.
# Check the exports and unversioned strong imports without loading target code.
_check_linux_module_api() {
    local bin="$1" module="$2" symbols
    shift 2
    symbols="$(LC_ALL=C readelf -W --dyn-syms "$bin" "$module")" || return 1
    LC_ALL=C awk -v entries="$*" '
        BEGIN { count = split(entries, expected, " ") }
        /^File: / { ++file; next }
        file == 1 && $7 != "UND" && ($5 == "GLOBAL" || $5 == "WEAK") { host[$8] = 1 }
        file == 2 && $5 == "GLOBAL" {
            if ($4 == "FUNC" && $6 == "DEFAULT" && $7 != "UND") exported[$8] = 1
            if ($7 == "UND" && $8 ~ /^nx_build_[a-f0-9]+$/ && length($8) == 41) marker = 1
            if ($7 == "UND" && $8 !~ /@/ && !($8 in host)) {
                print "missing host export: " $8
                missing = 1
            }
        }
        END {
            if (file != 2 || !marker || missing || length(exported) != count) exit 1
            for (i = 1; i <= count; i++) if (!(expected[i] in exported)) exit 1
        }
    ' <<< "$symbols" >&2 || { echo "error: incompatible module $module for $bin" >&2; return 1; }
}

# Keep executable and module filenames separate so callers can choose the
# installation directory without rediscovering files from a previous build.
linux_module_files() {
    local program="$1" file prefix="${3:-}"
    local -n result="$2"
    result=()
    while IFS= read -r file; do
        if [[ "$file" == "$program-"*.so ]]; then result+=("$prefix$file"); fi
    done < "$(dirname "${BASH_SOURCE[0]}")/../packaging/linux-modules.list"
    if (( !${#result[@]} )); then
        echo "error: no protocol modules listed for $program" >&2
        return 1
    fi
}

check_linux_runtime_elf() {
    local bin="$1" arch="$2" program="$3" module dir
    check_linux_core_elf "$bin" "$arch" || return 1
    case "$program" in
        nxc) return 0 ;;
        nxd|nxp) ;;
        *) echo "error: unknown Linux runtime $program" >&2; return 1 ;;
    esac
    dir="$(dirname "$bin")"
    local -a modules
    linux_module_files "$program" modules "$dir/" || return 1
    for module in "${modules[@]}"; do
        if [[ ! -f "$module" || -L "$module" ]]; then
            echo "error: missing regular protocol module $module" >&2
            return 1
        fi
        _check_linux_payload "$module" "$arch" dso || return 1
    done
    _check_linux_module_api "$bin" "$dir/$program-snell.so" nx_snell nx_snell_inbound nx_snell_registry || return 1
    _check_linux_module_api "$bin" "$dir/$program-ssh.so" nx_ssh || return 1
    _check_linux_module_api "$bin" "$dir/$program-shadowtls.so" nx_shadowtls nx_shadowtls_inbound || return 1
    _check_linux_module_api "$bin" "$dir/$program-openconnect.so" nx_openconnect nx_openconnect_raw || return 1
    local -a vpn_entries=(nx_openvpn nx_openvpn_raw) anytls_entries=(nx_anytls) naive_entries=(nx_naive)
    local -a ss_entries=(nx_shadowsocks) vless_entries=(nx_vless nx_vless_cache nx_vless_xhttp)
    local -a trojan_entries=(nx_trojan) tuic_entries=(nx_tuic) hysteria2_entries=(nx_hysteria2) masque_entries=(nx_masque)
    if [[ "$program" == nxd ]]; then
        vpn_entries+=(nx_openvpn_server)
        anytls_entries+=(nx_anytls_inbound)
        trojan_entries+=(nx_trojan_inbound)
        ss_entries+=(nx_shadowsocks_inbound nx_shadowsocks_udp)
        vless_entries+=(nx_vless_inbound nx_vless_xhttp_inbound nx_vless_h3)
        tuic_entries+=(nx_tuic_inbound)
        hysteria2_entries+=(nx_hysteria2_inbound)
        masque_entries+=(nx_masque_inbound)
        naive_entries+=(nx_naive_h2_inbound)
        _check_linux_module_api "$bin" "$dir/$program-tailscale.so" nx_tailscale nx_tailscale_system || return 1
        _check_linux_module_api "$bin" "$dir/$program-derp.so" nx_derp nx_derp_port nx_derp_stun nx_derp_key || return 1
        _check_linux_module_api "$bin" "$dir/$program-tor.so" nx_tor nx_tor_service nx_tor_signal nx_tor_bootstrap || return 1
    fi
    _check_linux_module_api "$bin" "$dir/$program-shadowsocks.so" "${ss_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-vless.so" "${vless_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-trojan.so" "${trojan_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-tuic.so" "${tuic_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-hysteria2.so" "${hysteria2_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-wireguard.so" nx_wireguard nx_wireguard_raw || return 1
    _check_linux_module_api "$bin" "$dir/$program-masque.so" "${masque_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-anytls.so" "${anytls_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-naive.so" "${naive_entries[@]}" || return 1
    _check_linux_module_api "$bin" "$dir/$program-openvpn.so" "${vpn_entries[@]}"
}

install_linux_modules() {
    local bin="$1" program="$2" dest="$3" dir module
    dir="$(dirname "$bin")"
    local -a modules
    linux_module_files "$program" modules || return 1
    for module in "${modules[@]}"; do
        if [[ ! -f "$dir/$module" || -L "$dir/$module" ]]; then
            echo "error: missing regular protocol module $dir/$module" >&2
            return 1
        fi
        install -Dm0644 "$dir/$module" "$dest/$module" || return 1
    done
}

compare_linux_modules() {
    local source_dir="$1" program="$2" installed_dir="$3" module
    local -a modules
    linux_module_files "$program" modules || return 1
    for module in "${modules[@]}"; do
        cmp "$source_dir/$module" "$installed_dir/$module" || return 1
    done
}

# Shared by the Arch and RPM packagers. Only publish files from this build.
collect_linux_packages() {
    local source_dir="$1" suffix="$2" destination="$3"
    shift 3
    local name program file paths path other
    local -a files=() required=() modules
    local -A owners=()
    for name in "$@"; do
        file="$name-$suffix"
        if [[ ! -f "$source_dir/$file" ]]; then
            echo "FAIL: missing $file" >&2
            return 1
        fi
        case "$file" in
            *.pkg.tar.zst)
                paths="$(tar --zstd -tf "$source_dir/$file" | awk '
                    {sub(/^\.\//, "")}
                    !/^\./ && !/\/$/ && NF {print "/" $0}
                ')" ;;
            *.rpm) paths="$(rpm -qlp "$source_dir/$file")" ;;
        esac
        case "$name" in
            nexus) program=nxd ;;
            nexus-tools) program=nxc ;;
            nexus-desktop) program=nxui ;;
            *) echo "FAIL: unexpected package $name" >&2; return 1 ;;
        esac
        required=("/usr/bin/$program")
        if [[ "$name" == nexus-desktop ]]; then
            linux_module_files nxp modules /usr/lib/nexus-desktop/ || return 1
            required+=(/usr/lib/nexus-desktop/nxp "${modules[@]}"
                /usr/share/applications/nexus-desktop.desktop
                /usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg)
        else
            required+=("/usr/share/bash-completion/completions/$program"
                "/usr/share/zsh/site-functions/_$program" "/usr/share/fish/vendor_completions.d/$program.fish")
        fi
        if [[ "$name" == nexus ]]; then
            linux_module_files nxd modules /usr/lib/nexus/ || return 1
            required+=("${modules[@]}"
                /usr/include/nexus/core_c_api.h /usr/include/nexus/protocol_plugin.h
                /usr/include/nexus/protocol_buffer.h
                /usr/include/nexus/protocol_datagram.h
                /usr/include/nexus/protocol_runtime.h
                /usr/lib/sysusers.d/nexus.conf
                /usr/lib/systemd/system/nxd.service /usr/lib/systemd/system/nxd@.service
                /usr/share/polkit-1/rules.d/50-nexus.rules)
        elif [[ "$name" == nexus-tools ]]; then
            required+=(/usr/lib/systemd/system/nxc-acme.service)
        fi
        for path in "${required[@]}"; do
            grep -qxF "$path" <<< "$paths" || { echo "FAIL: $file missing $path" >&2; return 1; }
        done
        if [[ "$name" != nexus-desktop ]] && grep -qxF "/usr/lib/nexus-desktop/nxp" <<< "$paths"; then
            echo "FAIL: $file contains the desktop's private core" >&2
            return 1
        fi
        for other in nxd nxc nxui nxp nexus nexus-tools nexus-desktop; do
            if [[ "$other" != "$program" ]] && grep -qxF "/usr/bin/$other" <<< "$paths"; then
                echo "FAIL: $file contains /usr/bin/$other" >&2
                return 1
            fi
        done
        while IFS= read -r path; do
            if [[ -n "${owners[$path]:-}" ]]; then
                echo "FAIL: $name and ${owners[$path]} both own $path" >&2
                return 1
            fi
            owners[$path]="$name"
            case "$path" in
                */systemd/*|*.service|*/sysusers.d/*|*/nxd-*.so|*/nxp-*.so)
                    for other in "${required[@]}"; do
                        [[ "$path" == "$other" ]] && continue 2
                    done
                    echo "FAIL: $file contains unexpected file $path" >&2
                    return 1 ;;
            esac
        done <<< "$paths"
        files+=("$file")
    done
    for file in "${files[@]}"; do
        install -m0644 "$source_dir/$file" "$destination/$file"
    done
    (
        cd "$destination"
        sha256sum "${files[@]}" > SHA256SUMS
        ls -lh "${files[@]}" SHA256SUMS
    )
}
