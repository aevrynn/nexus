export module dns.dhcp_upstream;
import std;
import containers.flat_hash_map;
import containers.inplace_vector;
import platform.ip_address;

export namespace dns {
    struct DhcpServerEntry {
        platform::IpAddress address{};
        std::uint32_t lease_ttl_seconds = 3600;
        std::string scope{};
        bool has_explicit_ttl = false;
        std::uint64_t lease_stamp = 0;
        std::optional<std::int64_t> expire_epoch_seconds{};
        bool lease_unlimited = false;
    };

    struct DhcpRetentionEntry {
        DhcpServerEntry server{};
        std::chrono::steady_clock::time_point expires_at{};
        bool unlimited = false;
    };

    // Per-lease retention tracker: preserves independent lease lifetimes (including
    // >24h and expire-never leases) and remembers finite lease deadlines by stamp so
    // A->B->A sequences or backward clock jumps cannot extend or rearm an expired lease.
    struct DhcpRetentionState {
        std::vector<DhcpRetentionEntry> active;
        containers::FlatHashMap<std::uint64_t, std::chrono::steady_clock::time_point> stamp_deadlines;
        std::deque<std::uint64_t> stamp_order;
        std::int64_t max_observed_utc = 0;
    };

    auto prune_dhcp_retention(DhcpRetentionState& state, std::chrono::steady_clock::time_point now) -> void;
    auto reconcile_dhcp_retention(DhcpRetentionState& state, std::span<DhcpServerEntry const> discovered,
        std::chrono::steady_clock::time_point now, bool authoritative_empty = false, bool partial_failure = false) -> void;

    [[nodiscard]] auto is_ipv6_link_local(platform::IpAddress const& addr) noexcept -> bool;
    [[nodiscard]] auto resolve_ipv6_scope_id(std::string_view scope) noexcept -> std::uint32_t;

    [[nodiscard]] auto parse_dhcp_option6(std::span<std::uint8_t const> bytes, std::uint32_t lease_ttl_seconds = 3600)
        -> containers::inplace_vector<DhcpServerEntry, 8>;

    [[nodiscard]] auto parse_dhcp_lease_text(std::string_view text, std::string_view interface_filter = {})
        -> containers::inplace_vector<DhcpServerEntry, 8>;

    [[nodiscard]] auto discover_dhcp_dns_servers(std::span<std::string_view const> candidate_paths = {},
        std::string_view interface_filter = {}, bool* authoritative_empty = nullptr, bool* partial_failure = nullptr)
        -> containers::inplace_vector<DhcpServerEntry, 8>;
}

namespace dns::detail {
    struct StableLeaseFile {
        bool stable = false;
        bool saw_retryable = false;
        bool has_mtime = false;
        std::int64_t mtime_s = 0;
        std::int64_t mtime_sub = 0;
        std::int64_t now_ref_s = 0;
        std::string content;
    };

    [[nodiscard]] auto read_stable_lease_file(std::filesystem::path const& file, std::size_t max_bytes,
        std::int64_t monotonic_utc_s) -> StableLeaseFile;
}
