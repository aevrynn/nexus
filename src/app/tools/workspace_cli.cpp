// CLI subcommands: `nexus workspace {compose|refresh-subscription|export-share|import-share|seal-sync|open-sync}`.
import std;
import cli.route_files;
import crypto;
import platform.os_fs;
import provider.workspace_compose;
import rulefile;

namespace {
    constexpr std::string_view workspace_usage =
        "usage:\n"
        "  nexus workspace compose --workspace <ws.json> --host <host.json> --secrets-dir <dir> [--active <id>] [--emit-kdl <out.kdl>] [--gc-secrets] [--previous-secret <path>...] [--untrusted] [--override-dns] [--json-result]\n"
        "  nexus workspace compose --host-override --raw-kdl <raw.kdl> --host <host.json> [--secrets-dir <dir>] [--workspace <dns-ws.json>] [--untrusted] [--override-dns] [--emit-kdl <out.kdl>] [--json-result]\n"
        "  nexus workspace refresh-subscription --workspace <ws.json> --subscription-id <id> --payload <file|-> [--format auto|uri|base64|clash|sing-box|sip008|ovpn] [--now-ms <ms>] [--out-workspace <out.json>] [--json-result]\n"
        "  nexus workspace export-share --workspace <ws.json> --id <target-id> [--id <id2>...] [--json-result]\n"
        "  nexus workspace import-share --workspace <ws.json> (--uri <nexus://...> | --uri-file <file>) [--subscription-id <sub-id>] [--out-workspace <out.json>] [--json-result]\n"
        "  nexus workspace seal-sync --workspace <ws.json> (--passphrase-file <file> | --passphrase-env <VAR>) [--device-label <lbl>] [--secrets-dir <dir>] [--out <env.enc>] [--json-result]\n"
        "  nexus workspace open-sync --envelope <v2.enc> (--passphrase-file <file> | --passphrase-env <VAR>) [--secrets-dir <dir>] [--out-workspace <ws.json>] [--json-result]\n";

    struct StringCleaner {
        std::string& s;
        ~StringCleaner() {
            if (!s.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()});
        }
    };

    auto resolve_path(std::string_view raw) -> std::filesystem::path {
        std::filesystem::path p(raw);
        if (p.is_relative()) if (auto wd = route_config::working_directory()) p = *wd / p;
        return p;
    }

    auto write_file_atomic(std::filesystem::path const& target, std::string_view content) -> std::expected<void, std::string> {
        return platform::write_private_file_atomic(target, content, true, false);
    }

    auto read_passphrase(std::string const& file, std::string const& env_var) -> std::expected<std::string, std::string> {
        if (!file.empty()) {
            auto raw = ::rulefile::read_private_file(resolve_path(file).string());
            if (!raw) return std::unexpected("passphrase file: " + raw.error());
            auto const b = raw->bytes();
            std::string_view sv(b.data(), b.size());
            while (!sv.empty() && (sv.back() == '\n' || sv.back() == '\r')) sv.remove_suffix(1);
            if (sv.empty()) return std::unexpected("passphrase file is empty");
            return std::string(sv);
        }
        char const* v = std::getenv(env_var.c_str());
        if (!v || !v[0]) return std::unexpected("passphrase environment variable is unset or empty: " + env_var);
        std::string p(v);
        while (!p.empty() && (p.back() == '\n' || p.back() == '\r')) p.pop_back();
        if (p.empty()) return std::unexpected("passphrase environment variable is empty");
        return p;
    }

    auto next_arg(int argc, char** argv, int& i, std::string_view flag) -> std::expected<std::string_view, int> {
        if (i + 1 >= argc || std::string_view(argv[i + 1]).empty()) {
            std::cerr << "missing or empty value for " << flag << '\n';
            return std::unexpected(2);
        }
        return std::string_view(argv[++i]);
    }

    auto set_once_arg(int argc, char** argv, int& i, std::string_view flag, std::string& dst) -> std::expected<void, int> {
        if (!dst.empty()) { std::cerr << "duplicate option: " << flag << '\n'; return std::unexpected(2); }
        auto v = next_arg(argc, argv, i, flag);
        if (!v) return std::unexpected(v.error());
        dst = *v;
        return {};
    }

    auto cmd_compose(int argc, char** argv) -> int {
        std::string ws_p, host_p, sec_d, active_id, emit_p, raw_kdl_p;
        std::vector<std::string> prev_secrets;
        bool json_result = false, gc_secrets = false, host_override = false, untrusted = false, override_dns = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--json-result") json_result = true;
            else if (a == "--gc-secrets") gc_secrets = true;
            else if (a == "--host-override") host_override = true;
            else if (a == "--untrusted") untrusted = true;
            else if (a == "--override-dns") override_dns = true;
            else if (a == "--workspace") { if (auto r = set_once_arg(argc, argv, i, a, ws_p); !r) return r.error(); }
            else if (a == "--raw-kdl") { if (auto r = set_once_arg(argc, argv, i, a, raw_kdl_p); !r) return r.error(); }
            else if (a == "--host") { if (auto r = set_once_arg(argc, argv, i, a, host_p); !r) return r.error(); }
            else if (a == "--secrets-dir") { if (auto r = set_once_arg(argc, argv, i, a, sec_d); !r) return r.error(); }
            else if (a == "--active") { if (auto r = set_once_arg(argc, argv, i, a, active_id); !r) return r.error(); }
            else if (a == "--emit-kdl") { if (auto r = set_once_arg(argc, argv, i, a, emit_p); !r) return r.error(); }
            else if (a == "--previous-secret") { auto v = next_arg(argc, argv, i, a); if (!v) return v.error(); prev_secrets.emplace_back(*v); }
            else { std::cerr << "unknown option: " << a << '\n' << workspace_usage; return 2; }
        }
        if (host_override) {
            if (raw_kdl_p.empty() || host_p.empty()) { std::cerr << workspace_usage; return 2; }
        } else {
            if (ws_p.empty() || host_p.empty() || sec_d.empty()) { std::cerr << workspace_usage; return 2; }
        }
        auto emit_err = [&](std::string msg) -> int {
            if (json_result) {
                provider::WorkspaceComposeResult r{}; r.errors.push_back(std::move(msg));
                std::cout << provider::serialize_compose_result_json(r);
            } else std::cerr << "workspace compose: " << msg << '\n';
            return 1;
        };
        auto host_t = ::rulefile::read_regular_file(resolve_path(host_p).string());
        if (!host_t) return emit_err("host file: " + host_t.error());
        provider::WorkspaceComposeOptions opts{};
        if (!sec_d.empty()) opts.secrets_dir = resolve_path(sec_d).string();
        opts.active_profile_id = active_id;
        opts.previous_secret_files = std::move(prev_secrets);
        opts.gc_orphan_secrets = gc_secrets;
        opts.untrusted_raw_kdl = untrusted;
        opts.override_dns = override_dns;

        provider::WorkspaceComposeResult res{};
        if (host_override) {
            auto raw_t = ::rulefile::read_regular_file(resolve_path(raw_kdl_p).string());
            if (!raw_t) return emit_err("raw-kdl file: " + raw_t.error());
            std::string dns_ws_text;
            if (!ws_p.empty()) {
                auto wt = ::rulefile::read_regular_file(resolve_path(ws_p).string());
                if (!wt) return emit_err("workspace file: " + wt.error());
                dns_ws_text = std::move(*wt);
            }
            res = provider::compose_raw_kdl_override(*raw_t, *host_t, opts, dns_ws_text);
        } else {
            auto ws_t = ::rulefile::read_regular_file(resolve_path(ws_p).string());
            if (!ws_t) return emit_err("workspace file: " + ws_t.error());
            res = provider::compose_workspace(*ws_t, *host_t, opts);
        }
        if (res.ok && !emit_p.empty()) {
            if (auto ok = write_file_atomic(resolve_path(emit_p), res.kdl); !ok) { res.ok = false; res.errors.push_back(ok.error()); }
        }
        if (json_result) { std::cout << provider::serialize_compose_result_json(res); return res.ok ? 0 : 1; }
        for (auto const& w : res.warnings) std::cerr << "warning: " << w << '\n';
        if (!res.ok) { for (auto const& e : res.errors) std::cerr << "workspace compose: " << e << '\n'; return 1; }
        if (emit_p.empty()) std::cout << res.kdl;
        return 0;
    }

    auto cmd_refresh_subscription(int argc, char** argv) -> int {
        std::string ws_p, sub_id, payload_p, fmt_s, now_s, out_ws;
        bool json_result = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--json-result") json_result = true;
            else if (a == "--workspace") { if (auto r = set_once_arg(argc, argv, i, a, ws_p); !r) return r.error(); }
            else if (a == "--subscription-id") { if (auto r = set_once_arg(argc, argv, i, a, sub_id); !r) return r.error(); }
            else if (a == "--payload") { if (auto r = set_once_arg(argc, argv, i, a, payload_p); !r) return r.error(); }
            else if (a == "--format") { if (auto r = set_once_arg(argc, argv, i, a, fmt_s); !r) return r.error(); }
            else if (a == "--now-ms") { if (auto r = set_once_arg(argc, argv, i, a, now_s); !r) return r.error(); }
            else if (a == "--out-workspace") { if (auto r = set_once_arg(argc, argv, i, a, out_ws); !r) return r.error(); }
            else { std::cerr << "unknown option: " << a << '\n' << workspace_usage; return 2; }
        }
        if (ws_p.empty() || sub_id.empty() || payload_p.empty()) { std::cerr << workspace_usage; return 2; }
        auto emit_err = [&](std::string msg) -> int {
            if (json_result) {
                provider::WorkspaceRefreshResult r{}; r.errors.push_back(std::move(msg));
                std::cout << provider::serialize_refresh_result_json(r);
            } else std::cerr << "workspace refresh-subscription: " << msg << '\n';
            return 1;
        };
        auto fmt = provider::parse_format(fmt_s, true);
        if (!fmt) return emit_err("unsupported --format: " + fmt_s);
        std::int64_t now_ms = 0;
        if (!now_s.empty()) {
            auto [p, ec] = std::from_chars(now_s.data(), now_s.data() + now_s.size(), now_ms);
            if (ec != std::errc{} || p != now_s.data() + now_s.size()) return emit_err("invalid --now-ms: " + now_s);
        }
        auto ws_t = ::rulefile::read_regular_file(resolve_path(ws_p).string());
        if (!ws_t) return emit_err("workspace file: " + ws_t.error());
        std::string payload;
        if (payload_p == "-") {
            constexpr std::size_t max_bytes = ::rulefile::max_file_bytes;
            std::array<char, 65536> buf{};
            while (std::cin) {
                std::cin.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                auto got = static_cast<std::size_t>(std::cin.gcount());
                if (got == 0) break;
                if (payload.size() + got > max_bytes)
                    return emit_err("payload exceeds maximum size");
                payload.append(buf.data(), got);
            }
            if (std::cin.bad()) return emit_err("failed reading payload from stdin");
        } else {
            auto pf = ::rulefile::read_regular_file(resolve_path(payload_p).string());
            if (!pf) return emit_err("payload file: " + pf.error());
            payload = std::move(*pf);
        }
        provider::WorkspaceRefreshOptions opts{.subscription_id = sub_id, .format = *fmt, .now_ms = now_ms};
        auto res = provider::refresh_workspace_subscription(*ws_t, payload, opts);
        if (res.ok && !out_ws.empty()) {
            if (auto ok = write_file_atomic(resolve_path(out_ws), res.workspace_json); !ok) { res.ok = false; res.errors.push_back(ok.error()); }
        }
        if (json_result) { std::cout << provider::serialize_refresh_result_json(res); return res.ok ? 0 : 1; }
        if (!res.ok) { for (auto const& e : res.errors) std::cerr << "workspace refresh-subscription: " << e << '\n'; return 1; }
        if (out_ws.empty()) std::cout << res.workspace_json << '\n';
        return 0;
    }

    auto cmd_export_share(int argc, char** argv) -> int {
        std::string ws_p;
        std::vector<std::string> ids;
        bool json_result = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--json-result") json_result = true;
            else if (a == "--workspace") { if (auto r = set_once_arg(argc, argv, i, a, ws_p); !r) return r.error(); }
            else if (a == "--id") { auto v = next_arg(argc, argv, i, a); if (!v) return v.error(); ids.emplace_back(*v); }
            else { std::cerr << "unknown option: " << a << '\n' << workspace_usage; return 2; }
        }
        if (ws_p.empty() || ids.empty()) { std::cerr << workspace_usage; return 2; }
        auto emit_err = [&](std::string msg) -> int {
            if (json_result) {
                provider::WorkspaceShareExportResult r{}; r.errors.push_back(std::move(msg));
                std::cout << provider::serialize_share_export_result_json(r);
            } else std::cerr << "workspace export-share: " << msg << '\n';
            return 1;
        };
        auto ws_t = ::rulefile::read_regular_file(resolve_path(ws_p).string());
        if (!ws_t) return emit_err("workspace file: " + ws_t.error());
        auto res = provider::export_workspace_share(*ws_t, ids);
        if (json_result) { std::cout << provider::serialize_share_export_result_json(res); return res.ok ? 0 : 1; }
        if (!res.ok) { for (auto const& e : res.errors) std::cerr << "workspace export-share: " << e << '\n'; return 1; }
        std::cout << res.uri << '\n';
        return 0;
    }

    auto cmd_import_share(int argc, char** argv) -> int {
        std::string ws_p, uri, uri_file, sub_id, out_ws;
        bool json_result = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--json-result") json_result = true;
            else if (a == "--workspace") { if (auto r = set_once_arg(argc, argv, i, a, ws_p); !r) return r.error(); }
            else if (a == "--uri") { if (auto r = set_once_arg(argc, argv, i, a, uri); !r) return r.error(); }
            else if (a == "--uri-file") { if (auto r = set_once_arg(argc, argv, i, a, uri_file); !r) return r.error(); }
            else if (a == "--subscription-id") { if (auto r = set_once_arg(argc, argv, i, a, sub_id); !r) return r.error(); }
            else if (a == "--out-workspace") { if (auto r = set_once_arg(argc, argv, i, a, out_ws); !r) return r.error(); }
            else { std::cerr << "unknown option: " << a << '\n' << workspace_usage; return 2; }
        }
        if (ws_p.empty() || (uri.empty() == uri_file.empty())) { std::cerr << workspace_usage; return 2; }
        auto emit_err = [&](std::string msg) -> int {
            if (json_result) {
                provider::WorkspaceShareImportResult r{}; r.errors.push_back(std::move(msg));
                std::cout << provider::serialize_share_import_result_json(r);
            } else std::cerr << "workspace import-share: " << msg << '\n';
            return 1;
        };
        auto ws_t = ::rulefile::read_regular_file(resolve_path(ws_p).string());
        if (!ws_t) return emit_err("workspace file: " + ws_t.error());
        if (!uri_file.empty()) {
            auto uf = ::rulefile::read_regular_file(resolve_path(uri_file).string());
            if (!uf) return emit_err("uri file: " + uf.error());
            uri = std::move(*uf);
        }
        auto res = provider::import_workspace_share(*ws_t, uri, sub_id);
        if (res.ok && !out_ws.empty()) {
            if (auto ok = write_file_atomic(resolve_path(out_ws), res.workspace_json); !ok) { res.ok = false; res.errors.push_back(ok.error()); }
        }
        if (json_result) { std::cout << provider::serialize_share_import_result_json(res); return res.ok ? 0 : 1; }
        if (!res.ok) { for (auto const& e : res.errors) std::cerr << "workspace import-share: " << e << '\n'; return 1; }
        if (out_ws.empty()) std::cout << res.workspace_json << '\n';
        return 0;
    }

    auto cmd_seal_sync(int argc, char** argv) -> int {
        std::string ws_p, pass_file, pass_env, label, sec_dir, out_p;
        bool json_result = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--passphrase" || a.starts_with("--passphrase=")) { std::cerr << "--passphrase on command line is forbidden; use --passphrase-file or --passphrase-env\n"; return 2; }
            if (a == "--json-result") json_result = true;
            else if (a == "--workspace") { if (auto r = set_once_arg(argc, argv, i, a, ws_p); !r) return r.error(); }
            else if (a == "--passphrase-file") { if (auto r = set_once_arg(argc, argv, i, a, pass_file); !r) return r.error(); }
            else if (a == "--passphrase-env") { if (auto r = set_once_arg(argc, argv, i, a, pass_env); !r) return r.error(); }
            else if (a == "--device-label") { if (auto r = set_once_arg(argc, argv, i, a, label); !r) return r.error(); }
            else if (a == "--secrets-dir") { if (auto r = set_once_arg(argc, argv, i, a, sec_dir); !r) return r.error(); }
            else if (a == "--out") { if (auto r = set_once_arg(argc, argv, i, a, out_p); !r) return r.error(); }
            else { std::cerr << "unknown option: " << a << '\n' << workspace_usage; return 2; }
        }
        if (ws_p.empty() || (pass_file.empty() == pass_env.empty())) { std::cerr << workspace_usage; return 2; }
        auto emit_err = [&](std::string msg) -> int {
            if (json_result) {
                provider::WorkspaceSyncSealResult r{}; r.errors.push_back(std::move(msg));
                std::cout << provider::serialize_sync_seal_result_json(r);
            } else std::cerr << "workspace seal-sync: " << msg << '\n';
            return 1;
        };
        auto ws_t = ::rulefile::read_regular_file(resolve_path(ws_p).string());
        if (!ws_t) return emit_err("workspace file: " + ws_t.error());
        auto pass = read_passphrase(pass_file, pass_env);
        if (!pass) return emit_err(pass.error());
        StringCleaner clean_pass{*pass};
        std::string resolved_sec = sec_dir.empty() ? std::string{} : resolve_path(sec_dir).string();
        auto res = provider::seal_workspace_sync(*ws_t, *pass, label, resolved_sec);
        if (res.ok && !out_p.empty()) {
            if (auto ok = write_file_atomic(resolve_path(out_p), res.envelope_json); !ok) { res.ok = false; res.errors.push_back(ok.error()); }
        }
        if (json_result) { std::cout << provider::serialize_sync_seal_result_json(res); return res.ok ? 0 : 1; }
        if (!res.ok) { for (auto const& e : res.errors) std::cerr << "workspace seal-sync: " << e << '\n'; return 1; }
        if (out_p.empty()) std::cout << res.envelope_json << '\n';
        return 0;
    }

    auto cmd_open_sync(int argc, char** argv) -> int {
        std::string env_p, pass_file, pass_env, sec_dir, out_ws;
        bool json_result = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "--passphrase" || a.starts_with("--passphrase=")) { std::cerr << "--passphrase on command line is forbidden; use --passphrase-file or --passphrase-env\n"; return 2; }
            if (a == "--json-result") json_result = true;
            else if (a == "--envelope") { if (auto r = set_once_arg(argc, argv, i, a, env_p); !r) return r.error(); }
            else if (a == "--passphrase-file") { if (auto r = set_once_arg(argc, argv, i, a, pass_file); !r) return r.error(); }
            else if (a == "--passphrase-env") { if (auto r = set_once_arg(argc, argv, i, a, pass_env); !r) return r.error(); }
            else if (a == "--secrets-dir") { if (auto r = set_once_arg(argc, argv, i, a, sec_dir); !r) return r.error(); }
            else if (a == "--out-workspace") { if (auto r = set_once_arg(argc, argv, i, a, out_ws); !r) return r.error(); }
            else { std::cerr << "unknown option: " << a << '\n' << workspace_usage; return 2; }
        }
        if (env_p.empty() || (pass_file.empty() == pass_env.empty())) { std::cerr << workspace_usage; return 2; }
        auto emit_err = [&](std::string msg) -> int {
            if (json_result) {
                provider::WorkspaceSyncOpenResult r{}; r.errors.push_back(std::move(msg));
                std::cout << provider::serialize_sync_open_result_json(r);
            } else std::cerr << "workspace open-sync: " << msg << '\n';
            return 1;
        };
        auto env_t = ::rulefile::read_regular_file(resolve_path(env_p).string());
        if (!env_t) return emit_err("envelope file: " + env_t.error());
        auto pass = read_passphrase(pass_file, pass_env);
        if (!pass) return emit_err(pass.error());
        StringCleaner clean_pass{*pass};
        std::string resolved_sec = sec_dir.empty() ? std::string{} : resolve_path(sec_dir).string();
        auto res = provider::open_workspace_sync(*env_t, *pass, resolved_sec);
        if (res.ok && !out_ws.empty()) {
            if (auto ok = write_file_atomic(resolve_path(out_ws), res.workspace_json); !ok) { res.ok = false; res.errors.push_back(ok.error()); }
        }
        if (json_result) { std::cout << provider::serialize_sync_open_result_json(res); return res.ok ? 0 : 1; }
        if (!res.ok) { for (auto const& e : res.errors) std::cerr << "workspace open-sync: " << e << '\n'; return 1; }
        if (out_ws.empty()) std::cout << res.workspace_json << '\n';
        return 0;
    }
}

auto nexus_workspace(int argc, char** argv) -> int {
    if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
        (argc == 1 ? std::cerr : std::cout) << workspace_usage;
        return argc == 1 ? 2 : 0;
    }
    std::string_view sub(argv[1]);
    if (argc == 3 && std::string_view(argv[2]) == "--help") { std::cout << workspace_usage; return 0; }
    if (sub == "compose") return cmd_compose(argc, argv);
    if (sub == "refresh-subscription") return cmd_refresh_subscription(argc, argv);
    if (sub == "export-share") return cmd_export_share(argc, argv);
    if (sub == "import-share") return cmd_import_share(argc, argv);
    if (sub == "seal-sync") return cmd_seal_sync(argc, argv);
    if (sub == "open-sync") return cmd_open_sync(argc, argv);
    std::cerr << "unknown workspace command: " << sub << '\n' << workspace_usage;
    return 2;
}
