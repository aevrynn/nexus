// Tailscale, OpenVPN, and OpenConnect DNS transports and active DNS context snapshot helpers.
export module cli.dns_endpoint_transports;
import std;
import capy;
import corosio;
import config;
import dns.corosio_query;
import dns.message;
import functional;
import net.datagram_frame;
import platform.ip_address;
import relay;
import rules;

export namespace cli::endpoint_dns_wire {
    inline auto normalize_label(std::string_view raw) -> std::string {
        while (raw.ends_with('.')) raw.remove_suffix(1);
        std::string out(raw);
        for (char& ch : out) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
        return out;
    }

    inline auto has_nonempty_search_domains(std::span<std::string const> domains) noexcept -> bool {
        for (auto const& raw : domains) {
            std::string_view v = raw;
            while (v.ends_with('.')) v.remove_suffix(1);
            if (!v.empty()) return true;
        }
        return false;
    }

    inline auto append_be16(std::vector<std::uint8_t>& out, std::uint16_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v & 0xff));
    }

    inline auto append_be32(std::vector<std::uint8_t>& out, std::uint32_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 24));
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
        out.push_back(static_cast<std::uint8_t>(v & 0xff));
    }

    inline auto encode_dns_labels(std::string_view domain, std::vector<std::uint8_t>& out) -> bool {
        if (domain.empty() || domain == ".") { out.push_back(0); return true; }
        while (domain.size() > 1 && domain.ends_with('.')) domain.remove_suffix(1);
        if (domain.empty() || domain.size() > 253) return false;
        std::size_t pos = 0;
        while (pos < domain.size()) {
            auto dot = domain.find('.', pos);
            auto len = (dot == std::string_view::npos ? domain.size() : dot) - pos;
            if (!len || len > 63) return false;
            out.push_back(static_cast<std::uint8_t>(len));
            out.insert(out.end(), domain.begin() + static_cast<std::ptrdiff_t>(pos),
                domain.begin() + static_cast<std::ptrdiff_t>(pos + len));
            if (dot == std::string_view::npos) break;
            pos = dot + 1;
        }
        out.push_back(0);
        return true;
    }

    inline auto decode_wire_name(std::span<std::uint8_t const> wire, std::size_t& offset,
                                 bool allow_compression = true) -> std::optional<std::string> {
        std::string name;
        std::size_t pos = offset;
        std::size_t end_after_first_jump = 0;
        std::size_t wire_size = 1;
        bool jumped = false;
        unsigned jumps = 0;
        while (pos < wire.size()) {
            auto len = wire[pos];
            if (len == 0) {
                offset = jumped ? end_after_first_jump : pos + 1;
                return name;
            }
            if ((len & 0xc0u) == 0xc0u) {
                if (!allow_compression || pos + 1 >= wire.size() || ++jumps > 128) return std::nullopt;
                std::size_t target = (static_cast<std::size_t>(len & 0x3fu) << 8u) | wire[pos + 1];
                if (target >= pos || target >= wire.size()) return std::nullopt;
                if (!jumped) { end_after_first_jump = pos + 2; jumped = true; }
                pos = target;
                continue;
            }
            if ((len & 0xc0u) != 0) return std::nullopt;
            if (pos + 1 + len > wire.size() || (wire_size += 1u + len) > 255u) return std::nullopt;
            if (!name.empty()) name.push_back('.');
            if (name.size() + len > 253) return std::nullopt;
            name.append(reinterpret_cast<char const*>(wire.data() + pos + 1), len);
            pos += 1 + len;
        }
        return std::nullopt;
    }

    inline auto decompress_rr_rdata(std::uint16_t type, std::uint16_t klass, std::span<std::uint8_t const> wire,
                                    std::size_t off, std::size_t len, std::vector<std::uint8_t>& out) -> bool {
        if (off > wire.size() || len > wire.size() - off) return false;
        auto const end = off + len;
        auto rd = wire.subspan(off, len);
        auto emit_name = [&](std::size_t& p, bool allow_ptr = true) -> bool {
            auto dec = decode_wire_name(wire, p, allow_ptr);
            return dec && p <= end && encode_dns_labels(*dec, out);
        };
        auto copy_range = [&](std::size_t a, std::size_t b) -> void {
            out.insert(out.end(), wire.begin() + static_cast<std::ptrdiff_t>(a),
                wire.begin() + static_cast<std::ptrdiff_t>(b));
        };
        switch (type) {
        case 1:
            if (klass == 3) {
                std::size_t p = off;
                if (!emit_name(p) || end - p != 2) return false;
                copy_range(p, end);
                return true;
            }
            copy_range(off, end);
            return true;
        case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: case 39: {
            std::size_t p = off;
            return emit_name(p) && p == end;
        }
        case 14: case 17: {
            std::size_t p = off;
            return emit_name(p) && emit_name(p) && p == end;
        }
        case 15: case 18: case 21: case 36: {
            if (len < 3) return false;
            out.insert(out.end(), rd.begin(), rd.begin() + 2);
            std::size_t p = off + 2;
            return emit_name(p) && p == end;
        }
        case 26: {
            if (len < 4) return false;
            out.insert(out.end(), rd.begin(), rd.begin() + 2);
            std::size_t p = off + 2;
            return emit_name(p) && emit_name(p) && p == end;
        }
        case 33: {
            if (len < 7) return false;
            out.insert(out.end(), rd.begin(), rd.begin() + 6);
            std::size_t p = off + 6;
            return emit_name(p) && p == end;
        }
        case 6: {
            std::size_t p = off;
            if (!emit_name(p) || !emit_name(p) || end - p != 20) return false;
            copy_range(p, end);
            return true;
        }
        case 35: {
            if (len < 7) return false;
            std::size_t p = off + 4;
            for (int i = 0; i < 3; ++i) {
                if (p >= end) return false;
                auto slen = wire[p];
                if (p + 1 + slen > end) return false;
                p += 1 + slen;
            }
            copy_range(off, p);
            return emit_name(p) && p == end;
        }
        case 46: {
            if (len < 19) return false;
            copy_range(off, off + 18);
            std::size_t p = off + 18;
            if (!emit_name(p, false)) return false;
            copy_range(p, end);
            return true;
        }
        case 47: {
            std::size_t p = off;
            if (!emit_name(p, false)) return false;
            copy_range(p, end);
            return true;
        }
        case 64: case 65: {
            if (len < 3) return false;
            out.insert(out.end(), rd.begin(), rd.begin() + 2);
            std::size_t p = off + 2;
            if (!emit_name(p, false)) return false;
            copy_range(p, end);
            return true;
        }
        default:
            copy_range(off, end);
            return true;
        }
    }

    inline auto same_responder(net::ProxyAddress const& a, net::ProxyAddress const& b) noexcept -> bool {
        if (a.family != b.family || a.length != b.length || a.port != b.port) return false;
        if (a.family != net::ProxyAddressFamily::ipv4 && a.family != net::ProxyAddressFamily::ipv6) return false;
        return std::equal(a.bytes.begin(), a.bytes.begin() + a.length, b.bytes.begin());
    }

    inline auto ip_to_endpoint(platform::IpAddress const& ip, std::uint16_t port) noexcept -> std::optional<corosio::endpoint> {
        if (!port) port = 53;
        if (ip.size == 4) {
            corosio::ipv4_address::bytes_type b{};
            std::copy_n(ip.bytes.begin(), 4, b.begin());
            return corosio::endpoint{corosio::ipv4_address(b), port};
        }
        if (ip.size == 16) return corosio::endpoint{corosio::ipv6_address(ip.bytes), port};
        return std::nullopt;
    }

    inline auto endpoint_to_proxy_address(corosio::endpoint const& ep) noexcept -> net::ProxyAddress {
        net::ProxyAddress target{};
        target.port = ep.port();
        if (ep.address().is_v4()) {
            target.family = net::ProxyAddressFamily::ipv4; target.length = 4;
            auto bytes = ep.address().to_v4().to_bytes();
            std::ranges::copy(bytes, target.bytes.begin());
        } else {
            target.family = net::ProxyAddressFamily::ipv6; target.length = 16;
            auto bytes = ep.address().to_v6().to_bytes();
            std::ranges::copy(bytes, target.bytes.begin());
        }
        return target;
    }

    inline auto domain_matches_search(std::string_view fqdn_norm, std::span<std::string const> search_domains) -> bool {
        for (auto const& raw : search_domains) {
            auto sd = normalize_label(raw);
            if (sd.empty()) continue;
            if (fqdn_norm == sd) return true;
            if (fqdn_norm.size() > sd.size() + 1 && fqdn_norm.ends_with(sd) &&
                fqdn_norm[fqdn_norm.size() - sd.size() - 1] == '.') return true;
        }
        return false;
    }

    template<class T, class Cancel>
    auto await_with_deadline(capy::task<T> task, std::chrono::steady_clock::time_point deadline, Cancel& cancel)
        -> capy::task<std::pair<bool, std::optional<T>>> {
        std::optional<T> value;
        auto op = [&]() -> capy::task<capy::results<>> {
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_callback on_stop(stop, [&]() noexcept { cancel(); });
            if (stop.stop_requested()) co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
            value.emplace(co_await std::move(task));
            co_return capy::results<>{std::error_code{}};
        };
        auto [ec] = co_await corosio::timeout(op(), deadline);
        co_return std::pair{capy::is_timeout(ec), std::move(value)};
    }
}

export namespace cli {
    struct EndpointDnsBinding {
        config::DnsServerKind kind = config::DnsServerKind::standard;
        std::string endpoint_tag{};
        std::optional<std::size_t> outbound_index{};
        std::weak_ptr<relay::SharedOutbounds const> outbounds{};
        bool require_outbounds = false;
        std::uint64_t config_generation = 0;
    };

    struct VpnDnsEndpoint {
        platform::IpAddress address{};
        std::uint16_t port = 53;
        auto operator==(VpnDnsEndpoint const&) const -> bool = default;
    };

    struct VpnDnsSnapshotData {
        std::vector<VpnDnsEndpoint> servers;
        std::vector<std::string> search_domains;
        bool is_default = false;
        auto operator==(VpnDnsSnapshotData const&) const -> bool = default;
    };

    using VpnDnsLookup = functional::copyable_function<
        std::optional<VpnDnsSnapshotData>(config::DnsServerKind kind, std::string_view endpoint_tag)>;
    using VpnDnsGenLookup = functional::copyable_function<
        std::optional<VpnDnsSnapshotData>(config::DnsServerKind kind, std::string_view endpoint_tag,
                                          std::uint64_t config_generation, void const* executor_id,
                                          bool allow_fallback)>;
    using VpnDnsRevisionFn = std::uint64_t(*)() noexcept;
    using EndpointDnsMetadataObserver = functional::copyable_function<void()>;

    auto register_vpn_dns_lookup(VpnDnsLookup lookup) -> void;
    auto register_vpn_dns_bridge_lookup(VpnDnsGenLookup lookup, VpnDnsRevisionFn rev_fn) -> void;
    auto clear_vpn_dns_lookup() noexcept -> void;
    [[nodiscard]] auto lookup_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag,
                                      std::uint64_t config_generation = 0,
                                      void const* executor_id = nullptr,
                                      bool allow_fallback = true)
        -> std::optional<VpnDnsSnapshotData>;
    // Returns a non-zero monotonic epoch when built-in endpoint metadata sources can be cached safely,
    // or 0 when a custom/non-versioned lookup hook is installed (disabling cross-query caching).
    [[nodiscard]] auto endpoint_dns_metadata_epoch() noexcept -> std::uint64_t;
    auto ensure_tailscale_dns_metadata_hook() noexcept -> void;

    namespace endpoint_dns_observer_detail {
        struct Hub {
            std::mutex mu;
            std::uint64_t next_id = 1;
            std::vector<std::pair<std::uint64_t, EndpointDnsMetadataObserver>> observers;
        };
        inline auto hub() -> Hub& {
            static Hub instance;
            return instance;
        }
        inline auto remove(std::uint64_t id) noexcept -> void {
            if (!id) return;
            try {
                auto& h = hub();
                std::lock_guard lk(h.mu);
                std::erase_if(h.observers, [id](auto const& item) { return item.first == id; });
            } catch (...) {}
        }
    }

    class EndpointDnsMetadataSubscription {
        std::uint64_t id_ = 0;
    public:
        EndpointDnsMetadataSubscription() = default;
        explicit EndpointDnsMetadataSubscription(std::uint64_t id) noexcept : id_(id) {}
        ~EndpointDnsMetadataSubscription() { reset(); }
        EndpointDnsMetadataSubscription(EndpointDnsMetadataSubscription&& o) noexcept
            : id_(std::exchange(o.id_, 0)) {}
        auto operator=(EndpointDnsMetadataSubscription&& o) noexcept -> EndpointDnsMetadataSubscription& {
            if (this != &o) { reset(); id_ = std::exchange(o.id_, 0); }
            return *this;
        }
        EndpointDnsMetadataSubscription(EndpointDnsMetadataSubscription const&) = delete;
        auto operator=(EndpointDnsMetadataSubscription const&) -> EndpointDnsMetadataSubscription& = delete;
        auto reset() noexcept -> void { endpoint_dns_observer_detail::remove(std::exchange(id_, 0)); }
    };

    inline auto notify_endpoint_dns_metadata_changed() noexcept -> void {
        try {
            std::vector<EndpointDnsMetadataObserver> snapshot;
            {
                auto& h = endpoint_dns_observer_detail::hub();
                std::lock_guard lk(h.mu);
                snapshot.reserve(h.observers.size());
                for (auto const& [id, fn] : h.observers) if (fn) snapshot.push_back(fn);
            }
            for (auto& fn : snapshot) {
                try { fn(); } catch (...) {}
            }
        } catch (...) {}
    }

    [[nodiscard]] inline auto subscribe_endpoint_dns_metadata(EndpointDnsMetadataObserver observer)
        -> EndpointDnsMetadataSubscription {
        ensure_tailscale_dns_metadata_hook();
        if (!observer) return {};
        auto& h = endpoint_dns_observer_detail::hub();
        std::lock_guard lk(h.mu);
        auto id = h.next_id++;
        h.observers.emplace_back(id, std::move(observer));
        return EndpointDnsMetadataSubscription{id};
    }

    struct ActiveDnsContextSnapshot {
        std::vector<std::string> owned_strings;
        std::vector<rules::DnsServerAddress> server_addresses;
        std::vector<rules::DnsSearchDomain> search_domains;
    };

    [[nodiscard]] auto collect_active_dns_context(config::DnsRouting const& routing,
                                                  std::uint64_t config_generation = 0)
        -> ActiveDnsContextSnapshot;

    // Re-anchors answers, authority, and additional records obtained for a search-expanded FQDN
    // onto the client's original question, preserving all valid RR types/classes/RDATA and EDNS OPT
    // while rewriting owner names matching expanded_qname.
    [[nodiscard]] inline auto reanchor_search_response(dns::Response const& upstream, std::string_view expanded_qname,
        dns::QueryMessage const& original, std::uint16_t id)
        -> std::expected<dns::Response, dns::detail::UdpError> {
        using namespace endpoint_dns_wire;
        auto wire = dns::make_query(id, original.question);
        if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
        auto const out_flags = static_cast<std::uint16_t>((upstream.flags & 0x859fu) | 0x8000u);
        (*wire)[2] = static_cast<std::uint8_t>(out_flags >> 8);
        (*wire)[3] = static_cast<std::uint8_t>(out_flags & 0xffu);
        auto const expanded_norm = normalize_label(expanded_qname);
        std::uint16_t total_records = 0;
        bool has_opt = false;
        auto emit_section = [&](dns::Section sec, std::uint16_t& count) -> std::expected<void, dns::detail::UdpError> {
            for (auto const& rr : upstream.records) {
                if (rr.section != sec) continue;
                if (rr.type == 24 || rr.type == 250) continue; // Strip wire-bound SIG(0)/TSIG after question rewrite.
                if (rr.type == 41) {
                    if (sec != dns::Section::additional || has_opt) continue;
                    if (rr.data_offset > upstream.wire.size() || rr.data_length > upstream.wire.size() - rr.data_offset)
                        return std::unexpected(dns::detail::UdpError::protocol);
                    if (total_records >= 128) break;
                    wire->push_back(0);
                    append_be16(*wire, rr.type);
                    append_be16(*wire, rr.klass);
                    append_be32(*wire, rr.ttl);
                    append_be16(*wire, static_cast<std::uint16_t>(rr.data_length));
                    wire->insert(wire->end(),
                        upstream.wire.begin() + static_cast<std::ptrdiff_t>(rr.data_offset),
                        upstream.wire.begin() + static_cast<std::ptrdiff_t>(rr.data_offset + rr.data_length));
                    if (wire->size() > 65535u) return std::unexpected(dns::detail::UdpError::protocol);
                    has_opt = true; ++count; ++total_records;
                    continue;
                }
                if (total_records >= 128) return std::unexpected(dns::detail::UdpError::protocol);
                std::vector<std::uint8_t> rdata;
                if (!decompress_rr_rdata(rr.type, rr.klass, upstream.wire, rr.data_offset, rr.data_length, rdata) ||
                    rdata.size() > 65535u) return std::unexpected(dns::detail::UdpError::protocol);
                if (normalize_label(rr.name) == expanded_norm) {
                    wire->insert(wire->end(), {0xc0, 0x0c});
                } else if (!encode_dns_labels(rr.name, *wire)) {
                    return std::unexpected(dns::detail::UdpError::protocol);
                }
                append_be16(*wire, rr.type);
                append_be16(*wire, rr.klass);
                append_be32(*wire, rr.ttl);
                append_be16(*wire, static_cast<std::uint16_t>(rdata.size()));
                wire->insert(wire->end(), rdata.begin(), rdata.end());
                if (wire->size() > 65535u) return std::unexpected(dns::detail::UdpError::protocol);
                ++count; ++total_records;
            }
            return {};
        };
        std::uint16_t an_count = 0, ns_count = 0, ar_count = 0;
        if (auto ok = emit_section(dns::Section::answer, an_count); !ok) return std::unexpected(ok.error());
        if (auto ok = emit_section(dns::Section::authority, ns_count); !ok) return std::unexpected(ok.error());
        if (auto ok = emit_section(dns::Section::additional, ar_count); !ok) return std::unexpected(ok.error());
        (*wire)[6] = static_cast<std::uint8_t>(an_count >> 8);
        (*wire)[7] = static_cast<std::uint8_t>(an_count & 0xffu);
        (*wire)[8] = static_cast<std::uint8_t>(ns_count >> 8);
        (*wire)[9] = static_cast<std::uint8_t>(ns_count & 0xffu);
        (*wire)[10] = static_cast<std::uint8_t>(ar_count >> 8);
        (*wire)[11] = static_cast<std::uint8_t>(ar_count & 0xffu);
        auto parsed = dns::parse_owned_response(std::move(*wire), id, original.question);
        if (!parsed) return std::unexpected(dns::detail::UdpError::protocol);
        return std::move(*parsed);
    }

    [[nodiscard]] auto prepare_endpoint_dns_transport(config::DnsServer const& server,
        EndpointDnsBinding binding = {}) -> std::expected<dns::detail::ProtectedQuery, std::string>;
}
