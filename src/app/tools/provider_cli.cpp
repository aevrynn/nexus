import std;
import cli.commands;
#ifdef NEXUS_CONTROL_SEQPACKET
import cli.local_control;
#endif
import platform.os_fs;
import cli.proxy_providers;
import cli.proxy_run_state;
import cli.route_files;
import cli.validate_config;
import config;
import coro.async_scheduler;
import rulefile;

namespace {
    constexpr cli::Usage usage{
        "usage: {} provider inspect (-c <file> | -C <dir>) [--host-override <file>] [--offline-cache]\n"
        "       {} provider sync (-c <file> | -C <dir>) [--host-override <file>] [--offline-cache] [-o <out.kdl|-> | --print-merged]\n"
        "       {} provider watch (-c <file> | -C <dir>) [--host-override <file>] [--offline-cache] -o <out.kdl>\n"
        "  -c, --config <file>       Read a provider manifest.\n"
        "  -C, --config-dir <dir>    Merge .kdl files in name order.\n"
        "  -o, --output <file>       Atomically publish validated native KDL. Use - for stdout with sync.\n"
#ifdef NEXUS_CONTROL_SEQPACKET
        "  --reload                 Reload the running service after writing an existing output file.\n"
#endif
        "  watch reads the manifest once and refreshes subscriptions at their update-interval-ms.\n"};

    struct Options {
        std::string_view command, source, host_override;
        std::string output;
        bool is_dir = false, offline = false, reload = false;
    };

    auto resolve_path(std::string_view input) -> std::filesystem::path {
        std::filesystem::path path(input);
        if (path.is_relative()) if (auto wd = route_config::working_directory()) path = *wd / path;
        return path;
    }

    auto parse_options(int argc, char** argv) -> std::optional<Options> {
        Options o{.command=argv[1]};
        if (o.command != "inspect" && o.command != "sync" && o.command != "watch") return {};
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
#ifdef NEXUS_CONTROL_SEQPACKET
            if (a == "--reload" && !o.reload) { o.reload = true; continue; }
#endif
            if (a == "--offline-cache") { o.offline = true; continue; }
            if (a == "--print-merged" && o.command == "sync" && o.output.empty()) { o.output = "-"; continue; }
            if (++i == argc || !*argv[i]) return {};
            if ((a == "-c" || a == "--config" || a == "-C" || a == "--config-dir") && o.source.empty()) {
                o.is_dir = a == "-C" || a == "--config-dir";
                o.source = argv[i];
            } else if (a == "--host-override" && o.host_override.empty()) o.host_override = argv[i];
            else if ((a == "-o" || a == "--output") && o.command != "inspect" && o.output.empty()) o.output = argv[i];
            else return {};
        }
        if (o.source.empty() || ((o.reload || o.command == "watch") && (o.output.empty() || o.output == "-"))) return {};
        return o;
    }

    using Candidate = cli::ProxyProviderManager::StagedReload;
    // A watch owns one output for its entire lifetime. A second publisher
    // honours the lock, but an editor can still replace or modify the file.
    struct Publication {
        platform::OsFileStat file{};
        bool uncertain = false;

        auto matches(std::string_view path) const -> bool {
            return file == platform::stat_file(path, false);
        }
        auto verify(std::string_view path, std::string_view text) const -> bool {
            if (!file.is_regular || file.size != text.size() || !matches(path)) return false;
            auto content = rulefile::read_regular_file(path, text.size());
            return content && *content == text && matches(path);
        }
        auto replace(std::string_view path, std::string_view text) -> std::expected<void, std::string> {
            if (!matches(path)) {
                uncertain = true;
                return std::unexpected("output changed before publication");
            }
            if (auto ok = rulefile::replace_file(path, text, &file); !ok) {
                if (!matches(path)) uncertain = true;
                return std::unexpected("cannot write output: " + ok.error());
            }
            file = platform::stat_file(path, false);
            if (!verify(path, text)) {
                uncertain = true;
                return std::unexpected("output changed or could not be verified after replacement");
            }
            return {};
        }
    };

    auto resolve_output(Options& o) -> std::expected<void, std::string> {
        if (o.output.empty() || o.output == "-") return {};
        auto output = resolve_path(o.output);
        std::error_code ec;
        auto parent = std::filesystem::canonical(output.has_parent_path() ? output.parent_path() : ".", ec);
        if (ec) return std::unexpected("cannot open output directory: " + ec.message());
        output = parent / output.filename();
        auto input = resolve_path(o.source);
        auto name = output.filename().string();
        if (name.empty() || name == "." || name == ".." || std::filesystem::is_directory(output, ec))
            return std::unexpected("expected an output file: " + o.output);
        if (std::filesystem::equivalent(input, output, ec) ||
            (o.is_dir && !name.starts_with('.') && name.ends_with(".kdl") && std::filesystem::equivalent(input, parent, ec)) ||
            (!o.host_override.empty() && std::filesystem::equivalent(resolve_path(o.host_override), output, ec)))
            return std::unexpected("provider output conflicts with an input or managed file: " + o.output);
        o.output = output.string();
        return {};
    }

    auto print_summaries(Candidate const& candidate, bool warnings_only = false) -> void {
        auto list = candidate.summaries();
        if (!warnings_only && list.empty()) std::cout << "no proxy-providers configured\n";
        for (auto const& p : list) {
            for (auto const& w : p.warnings) std::cerr << "warning: " << w << '\n';
            if (warnings_only) continue;
            std::cout << "provider=" << p.name
                      << " type=" << (p.type == config::ProxyProviderType::http ? "http" : "file")
                      << " proxies=" << p.proxy_count;
            if (!p.etag.empty()) std::cout << " etag=" << p.etag;
            if (p.userinfo) {
                if (p.userinfo->upload) std::cout << " upload=" << *p.userinfo->upload;
                if (p.userinfo->download) std::cout << " download=" << *p.userinfo->download;
                if (p.userinfo->total) std::cout << " total=" << *p.userinfo->total;
                if (p.userinfo->expire) std::cout << " expire=" << *p.userinfo->expire;
            }
            std::cout << '\n';
        }
        if (!warnings_only) std::cout.flush();
    }

#ifdef NEXUS_CONTROL_SEQPACKET
    // The control protocol uses non-empty tokens. Retain the ID and instance
    // from the same acknowledgement so a restarted service cannot satisfy it.
    auto field(std::string_view wire, std::string_view key) -> std::string_view {
        while (!wire.empty()) {
            auto end = wire.find_first_of(" \n");
            auto word = wire.substr(0, end);
            if (word.starts_with(key)) return word.substr(key.size());
            if (end == wire.npos) break;
            wire.remove_prefix(end + 1);
        }
        return {};
    }

    auto apply_output(std::string const& path, std::string_view text, std::string_view socket,
                      std::stop_token stop, Publication& state) -> std::expected<void, std::string> {
        using namespace std::chrono_literals;
        using Clock = std::chrono::steady_clock;
        if (socket.empty()) return std::unexpected("--reload requires a local control socket in the output configuration");
        if (!state.file.is_regular) return std::unexpected("--reload requires an existing regular output file");
        auto previous = rulefile::read_regular_file(path, std::numeric_limits<std::size_t>::max());
        if (!previous) return std::unexpected(std::move(previous.error()));
        std::array<std::string, 2> prepare{"reload", "prepare"};
        auto ready = cli::request_local_control(socket, {}, prepare, stop);
        if (!ready) return std::unexpected("cannot prepare service reload: " + ready.error());
        auto instance = field(*ready, "instance=");
        if (instance.empty() || field(*ready, "control-generation=").empty())
            return std::unexpected("invalid reload preparation reply");
        std::array<std::string, 3> reload{"reload", cli::content_id(text), std::string(instance)};
        if (stop.stop_requested()) return std::unexpected("publication canceled");
        auto changed = *previous != text;
        auto uncertain = [](std::string reason) {
            return std::unexpected("reload unconfirmed, check the service and output before retrying: " + reason);
        };
        if (changed) {
            if (auto ok = state.replace(path, text); !ok) return ok;
        }
        state.uncertain = true;
        if (!state.matches(path)) return uncertain("output changed before reload");
        auto rejected = [&](std::string reason) -> std::expected<void, std::string> {
            if (!state.matches(path)) return uncertain(reason + ", output changed and was left untouched");
            if (!changed) {
                state.uncertain = false;
                return std::unexpected(std::move(reason));
            }
            // Never restore over a newer writer, another service instance, or another publication.
            auto now = cli::request_local_control(socket, {}, prepare, stop);
            if (!now || *now != *ready) return uncertain(reason + ", service state changed or unavailable");
            if (!state.verify(path, text))
                return uncertain(reason + ", output could not be verified and was left untouched");
            if (auto ok = state.replace(path, *previous); !ok)
                return uncertain(reason + ", cannot restore previous output: " + ok.error());
            state.uncertain = false;
            return std::unexpected(reason + ", previous output restored");
        };
        // The foreground event loop also applies the reload. A slow reload can
        // delay both the acknowledgement and the first read of the result.
        auto deadline = Clock::now() + 30s;
        auto queued = cli::request_local_control(socket, {}, reload, stop, deadline);
        if (!queued) return uncertain(std::move(queued.error()));
        auto id = field(*queued, "id=");
        if (id.empty() || field(*queued, "instance=") != instance || field(*queued, "state=") != "pending")
            return uncertain("unexpected reload acknowledgement");
        std::array<std::string, 3> operation{"operation", std::string(id), std::string(instance)};
        auto backoff = 20ms;
        while (!stop.stop_requested() && Clock::now() < deadline) {
            auto response = cli::request_local_control(socket, {}, operation, stop, deadline);
            if (!response) return uncertain(std::move(response.error()));
            if (field(*response, "id=") != id || field(*response, "action=") != "reload")
                return uncertain("unexpected operation");
            auto result = field(*response, "state=");
            if (result == "succeeded") {
                if (!state.matches(path))
                    return std::unexpected("service reloaded but output changed, check the file before retrying");
                state.uncertain = false;
                return {};
            }
            if (result == "failed") {
                if (field(*response, "rejected=") != "1") return uncertain("service could not confirm rejection");
                auto reasons = field(*response, "restart-reasons=");
                if (field(*response, "restart-required=") == "1")
                    return rejected("restart required: " + std::string(reasons));
                return rejected("service rejected configuration");
            }
            if (result != "pending") return uncertain("invalid operation state");
            if (coro::async_wait_until(std::min(deadline, Clock::now() + backoff), stop)) break;
            backoff = std::min(500ms, backoff * 2);
        }
        return uncertain(stop.stop_requested() ? "canceled" : "operation timed out");
    }
#endif

    auto publish(Candidate& candidate, std::string_view text, Options const& o,
                 cli::run_detail::ConfigFetchStop const& stop, Publication& state)
        -> std::expected<void, std::string> {
        // Relative rule files must resolve exactly as they will when the output is opened.
        std::string_view path = o.output.empty() || o.output == "-" ? o.source : std::string_view(o.output);
        std::string control;
        if (auto ok = cli::validate_native_config(text, path, o.reload ? &control : nullptr); !ok) return ok;
        if (o.reload && control.empty()) return std::unexpected("--reload requires a control socket");
        if (stop.stop_requested()) return std::unexpected("publication canceled");
        if (!o.output.empty() && o.output != "-" && !state.matches(o.output)) {
            state.uncertain = true;
            return std::unexpected("output changed outside provider, publication stopped");
        }
        if (auto ok = candidate.persist_secrets(); !ok) return ok;
        if (stop.stop_requested()) return std::unexpected("publication canceled");
        if (o.output == "-") {
            std::cout << text;
            if (!text.empty() && text.back() != '\n') std::cout << '\n';
            if (!std::cout.flush()) return std::unexpected("cannot write expanded KDL to stdout");
        }
#ifdef NEXUS_CONTROL_SEQPACKET
        else if (o.reload) {
            if (auto ok = apply_output(o.output, text, control, stop.token, state); !ok) return ok;
        }
#endif
        else if (!o.output.empty()) {
            if (auto ok = state.replace(o.output, text); !ok) return ok;
        }
        candidate.published();
        print_summaries(candidate, o.output == "-");
        return {};
    }

    auto watch(Candidate& candidate, Options const& o, std::string_view raw,
               cli::run_detail::ConfigFetchStop const& stop, Publication& state) -> int {
        auto pool = candidate.needs_http_pool() ? cli::create_managed_http_pool() : nullptr;
        std::vector<std::string> errors;
        while (!stop.stop_requested()) {
            // The timer and an in-flight HTTPS request share the signal bridge's cancellation token.
            auto deadline = candidate.next_refresh();
            if (coro::async_wait_until(deadline, stop.token) || stop.stop_requested()) break;
            auto now = std::chrono::steady_clock::now();
            if (now < deadline) { std::cerr << "provider: timer interrupted\n"; return 1; }
            errors.clear();
            bool update = candidate.refresh_due(now, stop, pool.get(), errors);
            if (stop.stop_requested()) break;
            for (auto const& message : errors) std::cerr << "provider: " << message << '\n';
            if (!update) continue;
            auto next = candidate.expand_kdl(raw);
            if (!next) { std::cerr << "provider: " << next.error() << '\n'; continue; }
            if (auto ok = publish(candidate, *next, o, stop, state); !ok) {
                if (!state.uncertain && stop.stop_requested()) break;
                std::cerr << "provider: " << ok.error() << '\n';
                if (state.uncertain) return 1;
            }
        }
        return 0;
    }
}

auto nexus_provider(int argc, char** argv) -> int {
    if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help") ||
        (argc == 3 && std::string_view(argv[2]) == "--help")) {
        (argc == 1 ? std::cerr : std::cout) << usage;
        return argc == 1 ? 2 : 0;
    }
    auto options = parse_options(argc, argv);
    if (!options) { std::cerr << usage; return 2; }
    auto& o = *options;
    auto fail = [](std::string_view err) { std::cerr << "provider: " << err << '\n'; return 1; };
    cli::reset_proxy_signals();
    cli::run_detail::SignalGuard signals;
    if (auto ok = signals.install(false, false); !ok) return fail(ok.error());
    cli::run_detail::ProxyRunStop lifecycle;
    auto stop = lifecycle.fetch_stop(true);
    if ((o.reload || o.command == "watch") && !stop.arm()) return fail("cannot register cancellation");
    Publication state{};
    if (auto ok = resolve_output(o); !ok) return fail(ok.error());
    std::optional<rulefile::ExclusiveFileLock> writer;
    if (!o.output.empty() && o.output != "-") {
        auto lock = rulefile::try_acquire_exclusive_file_lock(o.output + ".lock");
        if (!lock) return fail(lock.error());
        if (!*lock) return fail("another publisher owns this output");
        writer = std::move(*lock);
        state.file = platform::stat_file(o.output, false);
        if (state.file.exists && !state.file.is_regular) return fail("expected a regular output file");
    }
    auto raw = cli::read_config_source(o.source, o.is_dir, o.host_override);
    if (!raw) return fail(raw.error());
    auto candidate = cli::ProxyProviderManager::prepare_readonly(*raw, o.source, o.offline, stop);
    if (stop.stop_requested()) return 0;
    if (!candidate) return fail(candidate.error());
    if (o.command == "inspect") {
        print_summaries(*candidate);
        return 0;
    }
    if (o.command == "watch" && !candidate->has_providers()) return fail("watch requires at least one proxy-provider");
    if (!o.output.empty() && o.output != "-" && candidate->references_file(o.output))
        return fail("provider output conflicts with an input or managed file: " + o.output);
    if (auto ok = publish(*candidate, candidate->expanded_kdl, o, stop, state); !ok)
        return !state.uncertain && stop.stop_requested() ? 0 : fail(ok.error());
    if (o.command != "watch") return 0;
    std::string{}.swap(candidate->expanded_kdl);
    return watch(*candidate, o, *raw, stop, state);
}
