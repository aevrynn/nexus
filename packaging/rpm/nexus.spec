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
%{!?with_tools:%define with_tools 0}
%{!?with_desktop:%define with_desktop 1}
%{!?with_slint_lib:%define with_slint_lib 0}

Name:           nexus
Version:        %{pkg_version}
Release:        %{pkg_release}
Summary:        Nexus C++26 modular network proxy core (glibc + PGO)
License:        Apache-2.0
URL:            https://github.com/aevrynn/nexus
AutoReqProv:    no
%{!?core_glibc:%define core_glibc 2.39}
Requires:       glibc >= %{core_glibc}
%if 0%{?core_libgcc}
Requires:       libgcc
%endif
Recommends:     ca-certificates
Suggests:       systemd
Suggests:       nexus-tools

%description
Standalone glibc + PGO network proxy core for Nexus with
automatic Linux io_uring to epoll runtime fallback, hardened systemd service
units, C ABI and protocol plugin headers, and shell completions.

%if 0%{?with_tools}
%package -n nexus-tools
Summary:        Nexus command-line management tools
AutoReqProv:    no
%{!?tools_glibc:%define tools_glibc 2.39}
Requires:       glibc >= %{tools_glibc}
%if 0%{?tools_libgcc}
Requires:       libgcc
%endif
Recommends:     ca-certificates
Suggests:       nexus

%description -n nexus-tools
Convert rules and configuration, manage workspaces and subscriptions,
run diagnostics and control an installed Nexus service.
%endif

%if 0%{?with_desktop}
%package -n nexus-desktop
Summary:        Nexus Desktop GUI client with bundled private core
AutoReqProv:    no
%{!?client_glibc:%define client_glibc 2.39}
Requires:       glibc >= %{client_glibc}
%if 0%{?client_libgcc}
Requires:       libgcc
%endif
Requires:       libstdc++
Requires:       fontconfig
Requires:       freetype
Requires:       libxkbcommon
Requires:       libinput
Requires:       systemd-libs
Requires:       mesa-libgbm
Recommends:     ca-certificates

%description -n nexus-desktop
Native Slint desktop controller for Nexus with a private client-only
core at /usr/lib/nexus-desktop/nxp. Ships no systemd service units and
installs cleanly independently or side-by-side with the standalone nexus package.
%endif

%prep
# Prebuilt binaries and packaging assets are passed directly via rpmbuild macros.

%build
# Prebuilt binaries are supplied by scripts/package-linux-rpm.sh.

%install

%if 0%{?with_core}
install -Dm0755 "%{core_bin}" "%{buildroot}/usr/bin/nxd"
install -Dm0644 "%{_sourcedir}/nxd-snell.so" "%{buildroot}/usr/lib/nexus/nxd-snell.so"
install -Dm0644 "%{_sourcedir}/nxd-ssh.so" "%{buildroot}/usr/lib/nexus/nxd-ssh.so"
install -Dm0644 "%{_sourcedir}/nxd-shadowtls.so" "%{buildroot}/usr/lib/nexus/nxd-shadowtls.so"
install -Dm0644 "%{_sourcedir}/nxd-openconnect.so" "%{buildroot}/usr/lib/nexus/nxd-openconnect.so"
install -Dm0644 "%{_sourcedir}/nxd-openvpn.so" "%{buildroot}/usr/lib/nexus/nxd-openvpn.so"
install -Dm0644 "%{repo_root}/include/nexus/core_c_api.h" "%{buildroot}/usr/include/nexus/core_c_api.h"
install -Dm0644 "%{repo_root}/include/nexus/protocol_plugin.h" "%{buildroot}/usr/include/nexus/protocol_plugin.h"
install -Dm0644 "%{repo_root}/packaging/systemd/nxd.service" "%{buildroot}/usr/lib/systemd/system/nxd.service"
install -Dm0644 "%{repo_root}/packaging/systemd/nxd@.service" "%{buildroot}/usr/lib/systemd/system/nxd@.service"
install -Dm0644 "%{repo_root}/packaging/systemd/nexus-sysusers.conf" "%{buildroot}/usr/lib/sysusers.d/nexus.conf"
install -Dm0644 "%{repo_root}/packaging/systemd/nexus.rules" "%{buildroot}/usr/share/polkit-1/rules.d/50-nexus.rules"
bash "%{repo_root}/packaging/completions/install-linux.sh" nxd "%{buildroot}/usr/share"
install -Dm0644 "%{repo_root}/packaging/README.md" "%{buildroot}/usr/share/doc/nexus/README.md"
%endif

%if 0%{?with_tools}
install -Dm0755 "%{tools_bin}" "%{buildroot}/usr/bin/nxc"
install -Dm0644 "%{repo_root}/packaging/systemd/nxc-acme.service" "%{buildroot}/usr/lib/systemd/system/nxc-acme.service"
bash "%{repo_root}/packaging/completions/install-linux.sh" nxc "%{buildroot}/usr/share"
install -Dm0644 "%{repo_root}/packaging/README.md" "%{buildroot}/usr/share/doc/nexus-tools/README.md"
%endif

%if 0%{?with_desktop}
install -Dm0755 "%{desktop_bin}" "%{buildroot}/usr/bin/nxui"
install -Dm0755 "%{client_bin}" "%{buildroot}/usr/lib/nexus-desktop/nxp"
install -Dm0644 "%{_sourcedir}/nxp-snell.so" "%{buildroot}/usr/lib/nexus-desktop/nxp-snell.so"
install -Dm0644 "%{_sourcedir}/nxp-ssh.so" "%{buildroot}/usr/lib/nexus-desktop/nxp-ssh.so"
install -Dm0644 "%{_sourcedir}/nxp-shadowtls.so" "%{buildroot}/usr/lib/nexus-desktop/nxp-shadowtls.so"
install -Dm0644 "%{_sourcedir}/nxp-openconnect.so" "%{buildroot}/usr/lib/nexus-desktop/nxp-openconnect.so"
install -Dm0644 "%{_sourcedir}/nxp-openvpn.so" "%{buildroot}/usr/lib/nexus-desktop/nxp-openvpn.so"
%if 0%{?with_slint_lib}
install -Dm0755 "%{slint_lib}" "%{buildroot}/usr/lib/nexus-desktop/libslint_cpp.so"
if command -v patchelf >/dev/null 2>&1; then
    patchelf --set-rpath '$ORIGIN/../lib/nexus-desktop' "%{buildroot}/usr/bin/nxui"
fi
%endif
install -Dm0644 "%{repo_root}/packaging/desktop/nexus-desktop.desktop" "%{buildroot}/usr/share/applications/nexus-desktop.desktop"
install -Dm0644 "%{repo_root}/desktop/ui/icons/nexus-prism.svg" "%{buildroot}/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg"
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
/usr/bin/nxd
/usr/lib/nexus/nxd-snell.so
/usr/lib/nexus/nxd-ssh.so
/usr/lib/nexus/nxd-shadowtls.so
/usr/lib/nexus/nxd-openconnect.so
/usr/lib/nexus/nxd-openvpn.so
/usr/include/nexus/core_c_api.h
/usr/include/nexus/protocol_plugin.h
/usr/lib/systemd/system/nxd.service
/usr/lib/systemd/system/nxd@.service
/usr/lib/sysusers.d/nexus.conf
/usr/share/polkit-1/rules.d/50-nexus.rules
/usr/share/bash-completion/completions/nxd
/usr/share/zsh/site-functions/_nxd
/usr/share/fish/vendor_completions.d/nxd.fish
/usr/share/doc/nexus/README.md
%endif

%if 0%{?with_tools}
%post -n nexus-tools
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%postun -n nexus-tools
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files -n nexus-tools
/usr/bin/nxc
/usr/lib/systemd/system/nxc-acme.service
/usr/share/bash-completion/completions/nxc
/usr/share/zsh/site-functions/_nxc
/usr/share/fish/vendor_completions.d/nxc.fish
/usr/share/doc/nexus-tools/README.md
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
/usr/bin/nxui
/usr/lib/nexus-desktop/nxp
/usr/lib/nexus-desktop/nxp-snell.so
/usr/lib/nexus-desktop/nxp-ssh.so
/usr/lib/nexus-desktop/nxp-shadowtls.so
/usr/lib/nexus-desktop/nxp-openconnect.so
/usr/lib/nexus-desktop/nxp-openvpn.so
%if 0%{?with_slint_lib}
/usr/lib/nexus-desktop/libslint_cpp.so
%endif
/usr/share/applications/nexus-desktop.desktop
/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg
/usr/share/doc/nexus-desktop/README.md
%endif
