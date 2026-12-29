#ifdef MCPP_FEATURE_ACME
import std;
import cli.commands;
import cli.proxy_services;
import cli.proxy_run_state;
import cli.route_files;
import config;
import coro.async_scheduler;
import functional;
import logging.cli;
#ifdef NEXUS_CONTROL_SEQPACKET
import cli.local_control;
#endif

namespace {
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;
    using Result = std::expected<void, std::string>;

    constexpr cli::Usage usage{
        "usage: {} acme renew|watch (-c <file> | -C <directory>)\n"
        "  renew  Obtain or renew certificates that are due, then exit.\n"
        "  watch  Keep renewing until terminated. Retry failed providers independently.\n"};

    auto renew(config::AcmeServiceConfig const& cfg, logging::Runtime& logs, std::stop_token stop,
               std::optional<cli::DnsChallengePublisher> publisher = {}) -> Result {
        auto issuer = cli::init_acme_service(cfg, logs);
        if (!issuer) return std::unexpected(std::move(issuer.error()));
        return cli::renew_acme_service(*issuer, stop, publisher);
    }

#ifdef NEXUS_CONTROL_SEQPACKET
    auto renew_tailscale(config::Config const& cfg, std::string const& tag, logging::Runtime& logs,
                         std::stop_token stop) -> Result {
        auto const& socket = cfg.control_socket;
        if (socket.empty()) return std::unexpected("Tailscale issuance requires control-socket");
        auto ep = std::ranges::find(cfg.endpoints, tag, &config::NamedEndpoint::name);
        if (ep == cfg.endpoints.end()) return std::unexpected("missing certificate endpoint");
        auto ts = std::get_if<config::TailscaleEndpoint>(&ep->config);
        if (!ts) return std::unexpected("certificate endpoint is not Tailscale");
        std::array<std::string, 3> discover{"acme", "domains", tag};
        auto names = cli::request_local_control(socket, {}, discover, stop);
        if (!names) return std::unexpected(std::move(names.error()));
        auto split = names->find('\n');
        if (split == std::string::npos || !split) return std::unexpected("invalid certificate domain reply");
        auto generation = names->substr(0, split);
        config::AcmeServiceConfig service;
        service.directory_url = "https://acme-v02.api.letsencrypt.org/directory";
        service.challenge = "dns-01";
        for (auto name : std::string_view(*names).substr(split + 1) | std::views::split('\n')) {
            if (name.empty()) return std::unexpected("empty certificate domain");
            service.domains.emplace_back(name.begin(), name.end());
        }
        if (service.domains.empty()) return std::unexpected("no Tailscale certificate domains");
        service.state_dir = cli::acme_cache_dir(ts->state_dir, socket, service.domains.front());
        std::string error;
        auto publish = [&](std::string_view domain, std::string_view value) -> bool {
            std::array<std::string, 6> add{"acme", "txt", tag, generation, std::string(domain), std::string(value)};
            auto deadline = Clock::now() + 15s;
            auto ticket = cli::request_local_control(socket, {}, add, stop);
            if (!ticket) { error = std::move(ticket.error()); return false; }
            std::array<std::string, 5> query{"acme", "result", tag, generation, std::move(*ticket)};
            auto delay = 50ms;
            while (!stop.stop_requested() && Clock::now() < deadline) {
                auto status = cli::request_local_control(socket, {}, query, stop, deadline);
                if (!status) { error = std::move(status.error()); return false; }
                if (*status == "done") return true;
                if (*status != "pending") { error = "invalid Tailscale challenge response"; return false; }
                auto wake = std::min(deadline, Clock::now() + delay);
                if (coro::async_wait_until(wake, stop) || Clock::now() < wake) break;
                delay = std::min(delay * 2, 500ms);
            }
            error = "Tailscale DNS publication interrupted or timed out";
            return false;
        };
        if (auto res = renew(service, logs, stop, cli::DnsChallengePublisher{publish}); !res)
            return error.empty() ? std::move(res) : Result(std::unexpected(std::move(error)));
        std::array<std::string, 4> install{"acme", "install", tag, generation};
        auto result = cli::request_local_control(socket, {}, install, stop);
        if (!result) return std::unexpected(std::move(result.error()));
        if (*result != "installed") return std::unexpected("invalid Tailscale installation reply");
        return {};
    }
#endif

    struct Job {
        std::string endpoint;
        std::chrono::milliseconds interval;
        Clock::time_point due{};
        std::chrono::seconds retry{5};
    };

    auto run(config::Config const& cfg, bool watch, std::stop_token stop) -> int {
        std::vector<Job> jobs;
        auto const& acme = cfg.services.acme;
        if (acme) jobs.push_back({{}, std::max(50ms, std::chrono::milliseconds(acme->check_interval_ms))});
        for (auto const& provider : cfg.certificate_providers) {
            if (provider.kind != config::CertificateProviderKind::tailscale) continue;
            if (std::ranges::find(jobs, provider.endpoint_tag, &Job::endpoint) == jobs.end())
                jobs.push_back({provider.endpoint_tag, 1min});
        }
        if (jobs.empty()) { std::cerr << "acme: no certificate providers configured\n"; return 1; }
        logging::Runtime logs;
        while (!stop.stop_requested()) {
            auto wake = Clock::time_point::max();
            bool failed = false;
            for (auto& job : jobs) {
                if (stop.stop_requested()) return 0;
                if (job.due <= Clock::now()) {
                    Result result;
                    if (job.endpoint.empty()) result = renew(*acme, logs, stop);
#ifdef NEXUS_CONTROL_SEQPACKET
                    else result = renew_tailscale(cfg, job.endpoint, logs, stop);
#else
                    else result = std::unexpected("Tailscale issuance requires local control support");
#endif
                    if (stop.stop_requested()) return 0;
                    if (!result) {
                        failed = true;
                        std::cerr << "acme: " << (job.endpoint.empty() ? "issuer" : job.endpoint)
                                  << ": " << result.error() << '\n';
                        job.due = Clock::now() + job.retry;
                        job.retry = std::min(300s, job.retry * 2);
                    } else {
                        job.retry = 5s;
                        job.due = Clock::now() + job.interval;
                    }
                }
                wake = std::min(wake, job.due);
            }
            if (!watch) return failed ? 1 : 0;
            if (coro::async_wait_until(wake, stop)) break;
            if (Clock::now() < wake) { std::cerr << "acme: timer interrupted\n"; return 1; }
        }
        return 0;
    }
}

auto nexus_acme(int argc, char** argv) -> int {
    if ((argc == 2 && std::string_view(argv[1]) == "--help") ||
        (argc == 3 && std::string_view(argv[2]) == "--help")) { std::cout << usage; return 0; }
    if (argc != 4 || !*argv[3]) { std::cerr << usage; return 2; }
    std::string_view action(argv[1]), option(argv[2]);
    bool directory = option == "-C" || option == "--config-dir";
    if ((action != "renew" && action != "watch") || (!directory && option != "-c" && option != "--config")) {
        std::cerr << usage;
        return 2;
    }
    auto fail = [](std::string_view err) { std::cerr << "acme: " << err << '\n'; return 1; };
    cli::reset_proxy_signals();
    cli::run_detail::SignalGuard signals;
    if (auto ok = signals.install(false, false); !ok) return fail(ok.error());
    cli::run_detail::ProxyRunStop lifecycle;
    auto stop = lifecycle.fetch_stop(true);
    if (!stop.arm()) return fail("cannot register cancellation");
    auto raw = cli::read_config_source(argv[3], directory, {});
    if (!raw) return fail(raw.error());
    auto cfg = config::parse_kdl(*raw);
    if (!cfg) return fail(cfg.error());
    return run(*cfg, action == "watch", stop.token);
}
#endif
