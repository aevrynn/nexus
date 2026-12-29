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

# Shared by the Arch and RPM packagers. Only publish files from this build.
collect_linux_packages() {
    local source_dir="$1" suffix="$2" destination="$3"
    shift 3
    local name program file paths path other
    local -a files=() required=()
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
            required+=(/usr/lib/nexus-desktop/nxp /usr/share/applications/nexus-desktop.desktop
                /usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg)
        else
            required+=("/usr/share/bash-completion/completions/$program"
                "/usr/share/zsh/site-functions/_$program" "/usr/share/fish/vendor_completions.d/$program.fish")
        fi
        if [[ "$name" == nexus ]]; then
            required+=(/usr/include/nexus/core_c_api.h /usr/lib/sysusers.d/nexus.conf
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
                */systemd/*|*.service|*/sysusers.d/*)
                    for other in "${required[@]}"; do
                        [[ "$path" == "$other" ]] && continue 2
                    done
                    echo "FAIL: $file contains unexpected service file $path" >&2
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
