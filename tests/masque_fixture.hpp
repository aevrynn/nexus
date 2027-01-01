#pragma once

// Exercise the production module with synchronous ports. The host only
// captures bytes and state transitions. Admission and parsing run in MASQUE.
namespace masque_fixture {
    namespace m = plugin::masque;

    inline auto keys() -> nx_key_services_v1 const& {
        static constexpr nx_crypto_v1 crypto{
            .cleanse = [](std::uint8_t* p, std::size_t n) { std::fill_n(p, n, 0); }
        };
        static constexpr nx_host_v1 host{.crypto = &crypto};
        static constexpr nx_key_services_v1 services{
            .host = &host,
            .monotonic_ns = []() -> std::int64_t { return 500000000; },
            .equal = [](std::uint8_t const* a, std::uint8_t const* b, std::size_t n) -> int {
                return std::memcmp(a, b, n) == 0;
            },
            .parse_ip = [](char const* p, std::size_t n, std::uint8_t* out) -> int {
                auto parsed = platform::parse_ip_address({p, n});
                if (!parsed) return -1;
                std::ranges::copy(parsed->view(), out);
                return parsed->size == 4 ? 4 : 6;
            },
            .format_ip = [](std::uint8_t family, std::uint8_t const* ip, char* p, std::size_t n) -> int {
                auto value = platform::format_ip_address({ip, family == 4 ? 4u : 16u});
                if (!value || value->size() >= n) return -1;
                std::ranges::copy(*value, p);
                p[value->size()] = 0;
                return static_cast<int>(value->size());
            }
        };
        return services;
    }

    struct Port {
        nx_quic_flow flow{};
        nx_quic_flow delivered{};
        nx_destination target{};
        nx_quic_stream stream{};
        std::uint64_t generation = 0, revision = 0;
        std::size_t limit = 1200;
        unsigned resets = 0, closed = 0, detached = 0, publications = 0;
        int ready = NX_QUIC_BLOCKED;
        bool block = false, reject = false, withdrawn = false;
        std::string status, path;
        std::vector<nx_ip_prefix> addresses;
        std::vector<nx_ip_route> routes;
        std::vector<m::Storage> received, datagrams, records;

        static auto get(void* p) -> Port& { return *static_cast<Port*>(p); }
        static auto join(nx_quic_bytes a, nx_quic_bytes b) -> m::Storage {
            m::Storage result;
            if (a.size) result.append_range(m::Bytes(a.data, a.size));
            if (b.size) result.append_range(m::Bytes(b.data, b.size));
            return result;
        }

        nx_ip_host_v1 ip{
            .version = NX_IP_HOST_ABI, .size = sizeof(nx_ip_host_v1), .context = this,
            .publish = [](void* p, std::uint64_t gen, nx_ip_network const* view) -> int {
                auto& self = get(p);
                if (self.reject || !view || gen != self.generation || view->revision <= self.revision) return -1;
                ++self.publications;
                self.revision = view->revision;
                self.withdrawn = (view->flags & NX_IP_WITHDRAWN) != 0;
                self.addresses.assign_range(std::span(view->addresses, view->address_count));
                self.routes.assign_range(std::span(view->include, view->include_count));
                return 0;
            },
            .emit_ip = [](void* p, std::uint64_t gen, std::uint64_t rev,
                          nx_ip_packet const* packets, std::size_t n) -> int {
                auto& self = get(p);
                if (gen != self.generation || rev != self.revision || self.withdrawn) return -1;
                for (auto const& item : std::span(packets, n))
                    self.received.emplace_back(item.data, item.data + item.length);
                return static_cast<int>(n);
            }
        };
        nx_quic_link_v1 link{
            .version = NX_QUIC_LINK_ABI, .size = sizeof(nx_quic_link_v1),
            .bind = [](void* p, std::int64_t, std::uint64_t gen) -> nx_ip_host_v1 const* {
                auto& self = get(p);
                self.generation = gen;
                self.revision = 0;
                return &self.ip;
            },
            .unbind = [](void* p, std::int64_t, std::uint64_t gen) {
                if (get(p).generation == gen) ++get(p).detached;
            }
        };
        nx_quic_forward_v1 forward{
            .version = NX_QUIC_FORWARD_ABI, .size = sizeof(nx_quic_forward_v1),
            .ready = [](void* p, std::int64_t, int status) -> int {
                get(p).ready = status;
                return NX_QUIC_OK;
            },
            .route_udp = [](void* p, nx_quic_flow flow, nx_quic_target target, std::uint32_t flags) -> int {
                auto& self = get(p);
                if (!(flags & NX_QUIC_FIXED_PEER) || !(flags & NX_QUIC_DONT_FRAGMENT) || !target.address)
                    return NX_QUIC_ERROR;
                self.flow = flow;
                self.target = *target.address;
                return NX_QUIC_OK;
            },
            .deliver = [](void* p, nx_quic_flow flow, nx_quic_target, nx_quic_bytes packet) -> int {
                auto& self = get(p);
                self.delivered = flow;
                self.received.push_back(join({}, packet));
                return NX_QUIC_OK;
            },
            .close_udp = [](void* p, nx_quic_flow) { ++get(p).closed; }
        };
        nx_quic_port_v1 api{
            .version = NX_QUIC_PORT_ABI, .size = sizeof(nx_quic_port_v1), .context = this,
            .open = [](void* p, std::uint32_t) -> nx_quic_stream* { return &get(p).stream; },
            .headers = [](void* p, std::int64_t, nx_h3_field const* fields, std::size_t count, std::uint32_t) -> int {
                for (auto const& h : std::span(fields, count)) {
                    std::string_view key(h.name, h.name_size);
                    if (key == ":status") get(p).status.assign(h.value, h.value_size);
                    if (key == ":path") get(p).path.assign(h.value, h.value_size);
                }
                return NX_QUIC_OK;
            },
            .reset = [](void* p, std::int64_t, std::uint64_t) -> int { ++get(p).resets; return NX_QUIC_OK; },
            .datagram_limit = [](void* p, std::int64_t) { return get(p).limit; },
            .datagram = [](void* p, std::int64_t, nx_quic_bytes a, nx_quic_bytes b) -> int {
                if (get(p).block) return NX_QUIC_BLOCKED;
                get(p).datagrams.push_back(join(a, b));
                return NX_QUIC_OK;
            },
            .forward = &forward, .link = &link,
            .write_record = [](void* p, std::int64_t, nx_quic_bytes a, nx_quic_bytes b) -> int {
                if (get(p).block) return NX_QUIC_BLOCKED;
                get(p).records.push_back(join(a, b));
                return NX_QUIC_OK;
            }
        };
        m::Config config;
        m::Connection connection;

        explicit Port(bool server, bool ip_mode = false)
            : config(keys(), server ? NX_INBOUND : NX_OUTBOUND, server), connection(config, api) {
            config.authority = "proxy.example";
            config.authorization = "Bearer approved";
            config.ip = ip_mode;
            if (server && !ip_mode)
                config.allow.push_back({{4, 32, {127, 0, 0, 1}}, 1, 65535});
        }

        auto request(this Port& self, std::string_view uri, std::string_view credential = "Bearer approved",
                     std::string_view protocol = "connect-udp", std::uint32_t flags = NX_QUIC_HTTP) -> int {
            auto fields = std::array{
                m::field(":method", "CONNECT"), m::field(":protocol", protocol), m::field(":scheme", "https"),
                m::field(":authority", "proxy.example"), m::field(":path", uri),
                m::field("proxy-authorization", credential), m::field("capsule-protocol", "?1")
            };
            self.status.clear();
            return self.connection.headers(self.stream, fields, flags);
        }
        auto destroy(this Port& self, std::int64_t next) -> bool {
            auto rc = self.connection.stream_event(self.stream, NX_QUIC_STREAM_DESTROY);
            self.stream.id = next;
            return !rc && !self.stream.state;
        }
        auto open_ip(this Port& self) -> bool {
            std::int64_t id = -1;
            auto response = std::array{m::field(":status", "200"), m::field("capsule-protocol", "?1")};
            return !self.connection.open(nullptr, id, nullptr) && id == self.stream.id &&
                !self.connection.headers(self.stream, response, NX_QUIC_HTTP) && self.ready == NX_QUIC_OK;
        }
    };
}
