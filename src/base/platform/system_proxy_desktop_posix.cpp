module platform.system_proxy;
import std;

namespace platform {
    namespace {
        using system_proxy_detail::run_proxy_cmd_capture;

        std::mutex g_proxy_mu;

        struct LinuxSnap {
            bool valid = false, gnome = false;
            std::string mode, pac, hh, hp, sh, sp, xh, xp, ignore_hosts, kread, kwrite, ktype, khttp, khttps, kpac;
        } g_linux_snap;

        struct GnomeField {
            char const* schema;
            char const* key;
            std::string LinuxSnap::* field;
        };

        constexpr std::array<GnomeField, 8> kGnomeFields{{
            {"org.gnome.system.proxy", "autoconfig-url", &LinuxSnap::pac},
            {"org.gnome.system.proxy", "ignore-hosts", &LinuxSnap::ignore_hosts},
            {"org.gnome.system.proxy.http", "host", &LinuxSnap::hh},
            {"org.gnome.system.proxy.http", "port", &LinuxSnap::hp},
            {"org.gnome.system.proxy.https", "host", &LinuxSnap::sh},
            {"org.gnome.system.proxy.https", "port", &LinuxSnap::sp},
            {"org.gnome.system.proxy.socks", "host", &LinuxSnap::xh},
            {"org.gnome.system.proxy.socks", "port", &LinuxSnap::xp},
        }};

        auto cap_gnome(char const* s, char const* k, std::string& d) -> void {
            (void)run_proxy_cmd_capture("gsettings", (char const* const[]){"gsettings", "get", s, k, nullptr}, &d);
        }
        auto set_gnome(char const* s, char const* k, std::string const& v) -> bool {
            return run_proxy_cmd_capture("gsettings", (char const* const[]){"gsettings", "set", s, k, v.c_str(), nullptr});
        }
        auto cap_kde(std::string const& kr, char const* k, std::string& d) -> void {
            (void)run_proxy_cmd_capture(kr.c_str(),
                (char const* const[]){kr.c_str(), "--file", "kioslaverc", "--group", "Proxy Settings", "--key", k, nullptr},
                &d, false);
        }
        auto set_kde(std::string const& kw, char const* k, std::string const& v) -> bool {
            return run_proxy_cmd_capture(kw.c_str(),
                (char const* const[]){kw.c_str(), "--file", "kioslaverc", "--group", "Proxy Settings", "--key", k, v.c_str(), nullptr});
        }
        auto prefer_kde_desktop() noexcept -> bool {
            char const* raw = std::getenv("XDG_CURRENT_DESKTOP");
            if (!raw || !*raw) return false;
            std::string lower(raw);
            for (char& c : lower) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            return (lower.contains("kde") || lower.contains("plasma")) && !lower.contains("gnome");
        }

        auto detect_kde(std::string& kread, std::string& kwrite) -> bool {
            std::string out;
            if (run_proxy_cmd_capture("which", (char const* const[]){"which", "kwriteconfig6", nullptr}, &out, false)) {
                kread = "kreadconfig6";
                kwrite = "kwriteconfig6";
                return true;
            }
            if (run_proxy_cmd_capture("which", (char const* const[]){"which", "kwriteconfig5", nullptr}, &out, false)) {
                kread = "kreadconfig5";
                kwrite = "kwriteconfig5";
                return true;
            }
            return false;
        }
    }

    auto query_system_proxy() -> SystemProxyStatus {
        SystemProxyStatus status;
        auto probe_kde = [&]() -> bool {
            std::string kr, kw;
            if (!detect_kde(kr, kw)) return false;
            status.supported = true;
            status.backend = kw;
            std::string pt;
            if (run_proxy_cmd_capture(kr.c_str(),
                    (char const* const[]){kr.c_str(), "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", nullptr},
                    &pt, false)) {
                status.enabled = (pt == "1" || pt == "2");
                if (pt == "2") cap_kde(kr, "Proxy Config Script", status.pac_url);
            }
            return true;
        };
        if (prefer_kde_desktop() && probe_kde()) return status;
        std::string mode;
        char const* gprobe[] = {"gsettings", "get", "org.gnome.system.proxy", "mode", nullptr};
        if (run_proxy_cmd_capture("gsettings", gprobe, &mode)) {
            status.supported = true;
            status.backend = "gsettings";
            status.enabled = (mode == "manual" || mode == "auto");
            (void)run_proxy_cmd_capture("gsettings",
                (char const* const[]){"gsettings", "get", "org.gnome.system.proxy.http", "host", nullptr}, &status.http_host);
            std::string hp;
            if (run_proxy_cmd_capture("gsettings",
                    (char const* const[]){"gsettings", "get", "org.gnome.system.proxy.http", "port", nullptr}, &hp)) {
                unsigned p = 0;
                if (std::from_chars(hp.data(), hp.data() + hp.size(), p).ec == std::errc{})
                    status.http_port = static_cast<std::uint16_t>(p);
            }
            (void)run_proxy_cmd_capture("gsettings",
                (char const* const[]){"gsettings", "get", "org.gnome.system.proxy.socks", "host", nullptr}, &status.socks_host);
            std::string sp;
            if (run_proxy_cmd_capture("gsettings",
                    (char const* const[]){"gsettings", "get", "org.gnome.system.proxy.socks", "port", nullptr}, &sp)) {
                unsigned p = 0;
                if (std::from_chars(sp.data(), sp.data() + sp.size(), p).ec == std::errc{})
                    status.socks_port = static_cast<std::uint16_t>(p);
            }
            return status;
        }
        if (probe_kde()) return status;
        status.backend = "none";
        return status;
    }

    auto enable_system_proxy(SystemProxyConfig const& cfg) -> std::expected<void, std::string> {
        if (auto ok = validate_system_proxy_config(cfg); !ok) return ok;
        std::lock_guard lock(g_proxy_mu);
        auto try_kde = [&]() -> std::optional<std::expected<void, std::string>> {
            std::string kr, kw;
            if (!detect_kde(kr, kw)) return std::nullopt;
            if (!g_linux_snap.valid) {
                g_linux_snap = {.valid = true, .gnome = false, .kread = kr, .kwrite = kw};
                cap_kde(kr, "ProxyType", g_linux_snap.ktype);
                cap_kde(kr, "httpProxy", g_linux_snap.khttp);
                cap_kde(kr, "httpsProxy", g_linux_snap.khttps);
                cap_kde(kr, "Proxy Config Script", g_linux_snap.kpac);
            }
            bool ok = true;
            if (!cfg.pac_url.empty()) {
                ok = set_kde(kw, "Proxy Config Script", cfg.pac_url) && set_kde(kw, "ProxyType", "2");
            } else {
                if (cfg.http_port != 0) {
                    auto host_fmt = (cfg.host.contains(':') && !cfg.host.starts_with('['))
                        ? std::format("[{}]", cfg.host) : cfg.host;
                    auto url = std::format("http://{}:{}", host_fmt, cfg.http_port);
                    ok = set_kde(kw, "httpProxy", url) && set_kde(kw, "httpsProxy", url);
                }
                ok = ok && set_kde(kw, "ProxyType", "1");
            }
            return ok ? std::expected<void, std::string>{} : std::unexpected("failed configuring KDE kioslaverc proxy");
        };
        if (prefer_kde_desktop()) {
            if (auto res = try_kde()) return *res;
        }
        std::string out;
        if (run_proxy_cmd_capture("gsettings",
                (char const* const[]){"gsettings", "get", "org.gnome.system.proxy", "mode", nullptr}, &out)) {
            if (!g_linux_snap.valid) {
                g_linux_snap = {.valid = true, .gnome = true, .mode = out};
                for (auto const& f : kGnomeFields) cap_gnome(f.schema, f.key, g_linux_snap.*(f.field));
            }
            auto bypass = format_gnome_ignore_hosts(cfg.bypass.empty() ? default_bypass_list() : cfg.bypass);
            if (!cfg.pac_url.empty())
                return (set_gnome("org.gnome.system.proxy", "autoconfig-url", cfg.pac_url) &&
                        set_gnome("org.gnome.system.proxy", "mode", "auto"))
                    ? std::expected<void, std::string>{} : std::unexpected("failed configuring GNOME PAC proxy");
            bool ok = true;
            if (cfg.http_port != 0) {
                auto ps = std::to_string(cfg.http_port);
                ok = ok && set_gnome("org.gnome.system.proxy.http", "host", cfg.host) &&
                           set_gnome("org.gnome.system.proxy.http", "port", ps) &&
                           set_gnome("org.gnome.system.proxy.https", "host", cfg.host) &&
                           set_gnome("org.gnome.system.proxy.https", "port", ps);
            }
            if (cfg.socks_port != 0)
                ok = ok && set_gnome("org.gnome.system.proxy.socks", "host", cfg.host) &&
                           set_gnome("org.gnome.system.proxy.socks", "port", std::to_string(cfg.socks_port));
            ok = ok && set_gnome("org.gnome.system.proxy", "ignore-hosts", bypass) &&
                       set_gnome("org.gnome.system.proxy", "mode", "manual");
            return ok ? std::expected<void, std::string>{} : std::unexpected("failed configuring GNOME gsettings proxy");
        }
        if (auto res = try_kde()) return *res;
        return std::unexpected("no supported desktop proxy backend (gsettings/kwriteconfig) found; use --shell-env");
    }

    auto disable_system_proxy() -> std::expected<void, std::string> {
        std::lock_guard lock(g_proxy_mu);
        if (g_linux_snap.valid) {
            bool ok = true;
            if (g_linux_snap.gnome) {
                for (auto const& f : kGnomeFields)
                    if (!(g_linux_snap.*(f.field)).empty())
                        ok = ok && set_gnome(f.schema, f.key, g_linux_snap.*(f.field));
                ok = ok && set_gnome("org.gnome.system.proxy", "mode",
                    g_linux_snap.mode.empty() ? "none" : g_linux_snap.mode);
                g_linux_snap = {};
                return ok ? std::expected<void, std::string>{} : std::unexpected("failed restoring GNOME gsettings proxy");
            }
            if (!g_linux_snap.khttp.empty()) ok = ok && set_kde(g_linux_snap.kwrite, "httpProxy", g_linux_snap.khttp);
            if (!g_linux_snap.khttps.empty()) ok = ok && set_kde(g_linux_snap.kwrite, "httpsProxy", g_linux_snap.khttps);
            ok = ok && set_kde(g_linux_snap.kwrite, "Proxy Config Script", g_linux_snap.kpac);
            ok = ok && set_kde(g_linux_snap.kwrite, "ProxyType",
                g_linux_snap.ktype.empty() ? "0" : g_linux_snap.ktype);
            g_linux_snap = {};
            return ok ? std::expected<void, std::string>{} : std::unexpected("failed restoring KDE kioslaverc proxy");
        }
        std::string out, kr, kw;
        if (prefer_kde_desktop() && detect_kde(kr, kw))
            return (set_kde(kw, "Proxy Config Script", "") && set_kde(kw, "ProxyType", "0"))
                ? std::expected<void, std::string>{} : std::unexpected("failed disabling KDE kioslaverc proxy");
        if (run_proxy_cmd_capture("gsettings",
                (char const* const[]){"gsettings", "get", "org.gnome.system.proxy", "mode", nullptr}, &out))
            return set_gnome("org.gnome.system.proxy", "mode", "none")
                ? std::expected<void, std::string>{} : std::unexpected("failed disabling GNOME gsettings proxy");
        if (detect_kde(kr, kw))
            return (set_kde(kw, "Proxy Config Script", "") && set_kde(kw, "ProxyType", "0"))
                ? std::expected<void, std::string>{} : std::unexpected("failed disabling KDE kioslaverc proxy");
        return std::unexpected("no supported desktop proxy backend found");
    }
}
