export module cli.proxy_listener_reload:options;
import std;
import config;

export namespace cli::run_detail {
    inline auto provider_refresh_process_options_match(config::Config const& a, config::Config const& b) noexcept -> bool {
        auto same_state = [](std::optional<config::StateOptions> const& x, std::optional<config::StateOptions> const& y) noexcept {
            if (x.has_value() != y.has_value()) return false;
            if (!x) return true;
            return x->directory == y->directory && x->cache_directory == y->cache_directory &&
                x->dns_cache_max_bytes == y->dns_cache_max_bytes &&
                x->ruleset_cache_max_bytes == y->ruleset_cache_max_bytes &&
                x->fakeip_per_mapping == y->fakeip_per_mapping;
        };
        auto same_ntp = [](std::optional<config::NtpConfig> const& x, std::optional<config::NtpConfig> const& y) noexcept {
            if (x.has_value() != y.has_value()) return false;
            if (!x) return true;
            return x->host == y->host && x->port == y->port &&
                x->interval_ms == y->interval_ms && x->timeout_ms == y->timeout_ms;
        };
        return a.workers == b.workers &&
            a.control_socket == b.control_socket &&
            a.control_read_uid == b.control_read_uid &&
            a.control_http == b.control_http &&
            a.selector_state_directory == b.selector_state_directory &&
            a.shutdown_grace_ms == b.shutdown_grace_ms &&
            a.sessions_per_listener == b.sessions_per_listener &&
            a.tcp_splice_pipes == b.tcp_splice_pipes &&
            same_state(a.state, b.state) &&
            same_ntp(a.ntp, b.ntp) &&
            a.services == b.services &&
            std::ranges::is_permutation(a.certificate_providers, b.certificate_providers) &&
            a.direct_network == b.direct_network;
    }
}
