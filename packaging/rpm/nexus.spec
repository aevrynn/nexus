%global debug_package %{nil}
%define _build_id_links none
%define __strip /bin/true
%define __brp_strip %{nil}
%define __brp_strip_comment_note %{nil}
%define __brp_strip_static_archive %{nil}
%define __brp_check_rpaths %{nil}

%{!?pkg_version:%define pkg_version 0.1.0}
%{!?pkg_release:%define pkg_release 1}
%{!?with_core:%define with_core 1}
%{!?with_desktop:%define with_desktop 1}
%{!?with_slint_lib:%define with_slint_lib 0}

Name:           nexus
Version:        %{pkg_version}
Release:        %{pkg_release}
Summary:        Nexus C++26 modular network proxy core (static musl + mimalloc + PGO)
License:        Apache-2.0
URL:            https://github.com/hiykhello/nexus
AutoReqProv:    no
Recommends:     ca-certificates
Suggests:       systemd

%description
Standalone static musl + mimalloc + PGO network proxy core for Nexus with
automatic Linux io_uring to epoll runtime fallback, hardened systemd service
units, C ABI header, and shell completions.

%if 0%{?with_desktop}
%package -n nexus-desktop
Summary:        Nexus Desktop GUI client with bundled private core
AutoReqProv:    no
Requires:       glibc
Requires:       libstdc++
Requires:       fontconfig
Requires:       freetype
Requires:       libxkbcommon
Requires:       libinput
Requires:       systemd-libs
Requires:       mesa-libgbm
Recommends:     ca-certificates

%description -n nexus-desktop
Native Slint desktop controller for Nexus with a private static client-only
core at /usr/lib/nexus-desktop/nexus. Ships no systemd service units and
installs cleanly independently or side-by-side with the standalone nexus package.
%endif

%prep
# Prebuilt binaries and packaging assets are passed directly via rpmbuild macros.

%build
# Prebuilt binaries are supplied by scripts/package-linux-rpm.sh.

%install
rm -rf %{buildroot}

%if 0%{?with_core}
install -Dm0755 "%{core_bin}" "%{buildroot}/usr/bin/nexus"
install -Dm0644 "%{repo_root}/include/nexus/core_c_api.h" "%{buildroot}/usr/include/nexus/core_c_api.h"
install -Dm0644 "%{repo_root}/packaging/systemd/nexus.service" "%{buildroot}/usr/lib/systemd/system/nexus.service"
install -Dm0644 "%{repo_root}/packaging/systemd/nexus@.service" "%{buildroot}/usr/lib/systemd/system/nexus@.service"
install -Dm0644 "%{repo_root}/packaging/systemd/nexus-sysusers.conf" "%{buildroot}/usr/lib/sysusers.d/nexus.conf"
install -Dm0644 "%{repo_root}/packaging/systemd/nexus.rules" "%{buildroot}/usr/share/polkit-1/rules.d/50-nexus.rules"
install -Dm0644 "%{repo_root}/packaging/completions/nexus.bash" "%{buildroot}/usr/share/bash-completion/completions/nexus"
install -Dm0644 "%{repo_root}/packaging/completions/_nexus" "%{buildroot}/usr/share/zsh/site-functions/_nexus"
install -Dm0644 "%{repo_root}/packaging/completions/nexus.fish" "%{buildroot}/usr/share/fish/vendor_completions.d/nexus.fish"
install -Dm0644 "%{repo_root}/packaging/README.md" "%{buildroot}/usr/share/doc/nexus/README.md"
%endif

%if 0%{?with_desktop}
install -Dm0755 "%{desktop_bin}" "%{buildroot}/usr/bin/nexus-desktop"
install -Dm0755 "%{client_bin}" "%{buildroot}/usr/lib/nexus-desktop/nexus"
%if 0%{?with_slint_lib}
install -Dm0755 "%{slint_lib}" "%{buildroot}/usr/lib/nexus-desktop/libslint_cpp.so"
if command -v patchelf >/dev/null 2>&1; then
    patchelf --set-rpath '$ORIGIN/../lib/nexus-desktop' "%{buildroot}/usr/bin/nexus-desktop"
fi
%endif
install -Dm0644 "%{repo_root}/packaging/desktop/nexus-desktop.desktop" "%{buildroot}/usr/share/applications/nexus-desktop.desktop"
install -Dm0644 "%{repo_root}/packaging/desktop/nexus-desktop.svg" "%{buildroot}/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg"
install -Dm0644 "%{repo_root}/packaging/README.md" "%{buildroot}/usr/share/doc/nexus-desktop/README.md"
%endif

%if 0%{?with_core}
%post
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/nexus.conf >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
/usr/bin/nexus
/usr/include/nexus/core_c_api.h
/usr/lib/systemd/system/nexus.service
/usr/lib/systemd/system/nexus@.service
/usr/lib/sysusers.d/nexus.conf
/usr/share/polkit-1/rules.d/50-nexus.rules
/usr/share/bash-completion/completions/nexus
/usr/share/zsh/site-functions/_nexus
/usr/share/fish/vendor_completions.d/nexus.fish
/usr/share/doc/nexus/README.md
%endif

%if 0%{?with_desktop}
%post -n nexus-desktop
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || :
fi

%postun -n nexus-desktop
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications >/dev/null 2>&1 || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || :
fi

%files -n nexus-desktop
/usr/bin/nexus-desktop
/usr/lib/nexus-desktop/nexus
%if 0%{?with_slint_lib}
/usr/lib/nexus-desktop/libslint_cpp.so
%endif
/usr/share/applications/nexus-desktop.desktop
/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg
/usr/share/doc/nexus-desktop/README.md
%endif
