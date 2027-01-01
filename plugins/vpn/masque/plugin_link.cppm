module;
#include <nexus/protocol_quic_tunnel.h>
export module plugin.masque.link;
import std;
import plugin.masque.capsule;
import plugin.masque.address;
import plugin.masque.packet;
import plugin.masque.control;
import plugin.masque.config;

export namespace plugin::masque {
    inline auto wire(Bytes input) noexcept -> nx_quic_bytes { return {input.data(), input.size()}; }

    inline auto send_packet(nx_quic_port_v1 const& port, std::int64_t stream, Bytes bytes, bool reliable) -> int {
        if (port.datagram_limit(port.context, stream) > bytes.size()) {
            static constexpr std::uint8_t context = 0;
            return port.datagram(port.context, stream, {&context, 1}, wire(bytes));
        }
        if (!reliable) return NX_QUIC_ERROR;
        std::array<std::uint8_t, 6> scratch;
        auto head = datagram_prefix(scratch, bytes.size());
        return port.write_record(port.context, stream, wire(head), wire(bytes));
    }

    inline auto address(std::uint8_t family, Ip const& value) noexcept -> nx_ip_address {
        nx_ip_address result{.family = family};
        std::ranges::copy(value, result.bytes);
        return result;
    }

    // A link binds exactly one authenticated request to one packet port.
    // The port owns the networking side. All wire state and policy, including
    // whether a requested prefix is granted, stay with this stream.
    class Link {
        Config const& config_;
        nx_quic_port_v1 const& port_;
        std::int64_t stream_;
        std::uint64_t generation_, revision_ = 0;
        nx_ip_host_v1 const* host_ = nullptr;
        Scope scope_;
        std::optional<LeasePool::Lease> lease_;
        std::vector<Prefix> local_;
        std::vector<Range> routes_, advertised_;
        History history_;
        Solicitation requests_;
        Storage pending_report_;
        std::int64_t next_mtu_report_ = 0;
        bool have_routes_ = false, withdrawn_ = false;

        [[nodiscard]] auto publish(this Link& self) -> bool {
            std::array<nx_ip_prefix, 16> local;
            std::vector<nx_ip_prefix> extra;
            auto const& source = self.config_.server ? self.config_.local : self.local_;
            if (source.size() > local.size()) extra.resize(source.size());
            auto* addresses = extra.empty() ? local.data() : extra.data();
            std::ranges::transform(source, addresses, [](Prefix const& item) {
                return nx_ip_prefix{address(item.family, item.ip), item.bits};
            });
            // A lease has at most one prefix per family. Keep the usual
            // single- and dual-stack snapshots on the stack, while retaining
            // the full route count for clients with larger routing tables.
            std::array<nx_ip_route, 2> local_routes;
            std::unique_ptr<nx_ip_route[]> extra_routes;
            if (!self.config_.server && !source.empty() && self.routes_.size() > local_routes.size())
                extra_routes = std::make_unique_for_overwrite<nx_ip_route[]>(self.routes_.size());
            auto* routes = extra_routes ? extra_routes.get() : local_routes.data();
            std::size_t count = 0;
            if (self.config_.server) {
                // The server device routes the assigned client prefixes.
                for (auto const& prefix : self.lease_->addresses())
                    routes[count++] = {{address(prefix.family, prefix.ip), prefix.bits}};
            } else if (!source.empty()) {
                bool v4 = false, v6 = false;
                for (auto const& prefix : source) (prefix.family == 4 ? v4 : v6) = true;
                for (auto const& route : self.routes_) {
                    if (!(route.family == 4 ? v4 : v6)) continue;
                    routes[count++] = {{address(route.family, route.first), 0},
                        address(route.family, route.last), route.protocol};
                }
            }
            nx_ip_network snapshot{
                .revision = self.revision_ + 1, .mtu = self.config_.mtu,
                .flags = !self.config_.server && source.empty() ? NX_IP_WITHDRAWN : 0u,
                .addresses = addresses, .address_count = source.size(),
                .include = routes, .include_count = count
            };
            if (self.host_->publish(self.host_->context, self.generation_, &snapshot)) return false;
            self.revision_ = snapshot.revision;
            self.pending_report_.clear();
            return true;
        }

        [[nodiscard]] auto update_addresses(this Link& self, Bytes body) -> bool {
            auto values = decode_addresses(body, false, self.config_.server ? 2 : 8);
            if (!values) return false;
            if (self.config_.server) return !values->count;
            if (!self.requests_.acknowledge(values->view())) return false;
            if (self.config_.protocol != "connect-ip") return true;
            std::vector<Prefix> next;
            next.reserve(values->count);
            for (auto const& item : values->view()) {
                if (item.rejection()) continue;
                if (self.config_.system && !usable(item.prefix.family, item.prefix.ip)) return false;
                if (item.prefix.ip == Ip{} || (item.prefix.family == 6 && self.config_.mtu < 1280)) continue;
                next.push_back(item.prefix);
            }
            if (self.config_.system) {
                for (auto const& item : self.config_.local)
                    if (std::ranges::find(next, item.family, address_family) == next.end()) next.push_back(item);
            }
            if (self.local_ == next && self.revision_) return true;
            self.local_ = std::move(next);
            return self.publish();
        }

        [[nodiscard]] auto update_routes(this Link& self, Bytes body) -> bool {
            auto routes = decode_routes(body);
            if (!routes) return false;
            if (self.config_.server || (self.have_routes_ && self.advertised_ == *routes)) return true;
            self.have_routes_ = true;
            self.advertised_ = std::move(*routes);
            self.routes_.clear();
            for (auto const& entry : self.advertised_) {
                auto scoped = self.scope_.apply(entry);
                if (!scoped) continue;
                if (self.config_.routes.empty() && !self.config_.system) self.routes_.push_back(*scoped);
                else for (auto const& allowed : self.config_.routes)
                    if (auto common = scoped->intersection(allowed)) self.routes_.push_back(*common);
            }
            return normalize(self.routes_) && self.publish();
        }

        [[nodiscard]] auto control(this Link& self, Bytes bytes) -> bool {
            return self.port_.write_record(self.port_.context, self.stream_, {}, wire(bytes)) == NX_QUIC_OK;
        }

        [[nodiscard]] auto assign(this Link& self, std::span<Address const> requested) -> bool {
            auto response = answer(self.lease_->addresses(), requested);
            if (!response) return false;
            ControlOutput output;
            return self.control(output.addresses(Capsule::assign, response->view()));
        }

        [[nodiscard]] auto permits(this Link const& self, Packet const& packet, bool inbound) noexcept -> bool {
            auto const& config = self.config_;
            if (packet.noninitial || ((config.server || config.system) && (packet.fragmented || !packet.hops)))
                return false;
            auto from_client = config.server == inbound;
            auto const& local = from_client ? packet.source : packet.destination;
            auto const& remote = from_client ? packet.destination : packet.source;
            if (!self.scope_.matches(packet.family, packet.protocol, remote)) return false;
            if (config.server) {
                if (std::ranges::none_of(self.lease_->addresses(), [&](Prefix const& prefix) {
                    return prefix.family == packet.family && prefix.includes(local);
                })) return false;
            } else {
                if (std::ranges::none_of(self.local_, [&](Prefix const& addr) {
                    return addr.family == packet.family && addr.ip == local;
                })) return false;
                if (config.system && !usable(packet.family, remote)) return false;
                if (!config.system && (inbound || (!self.have_routes_ && config.routes.empty()))) return true;
            }
            return std::ranges::any_of(self.routes_, [&](Range const& route) {
                return route.matches(packet.family, packet.protocol, remote);
            });
        }

    public:
        Link(Config const& config, nx_quic_port_v1 const& port, std::int64_t stream,
             std::uint64_t generation, Scope scope)
            : config_(config), port_(port), stream_(stream), generation_(generation), scope_(std::move(scope)) {}
        Link(Link const&) = delete;
        auto operator=(Link const&) -> Link& = delete;
        ~Link() {
            if (host_) port_.link->unbind(port_.context, stream_, generation_);
        }

        [[nodiscard]] auto bind(this Link& self) -> bool {
            auto const& config = self.config_;
            if (config.server) {
                self.lease_.emplace(config.pool);
                auto leased = self.lease_->addresses();
                if (leased.empty()) return false;
                for (auto const& item : config.routes) {
                    if (std::ranges::find(leased, item.family, address_family) == leased.end()) continue;
                    if (auto active = self.scope_.apply(item)) self.routes_.push_back(*active);
                }
                if (self.routes_.empty() || !normalize(self.routes_)) return false;
            }
            self.host_ = self.port_.link->bind(self.port_.context, self.stream_, self.generation_);
            auto* host = self.host_;
            if (!host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
                !host->publish || !host->emit_ip) return false;
            return !config.server || self.publish();
        }

        [[nodiscard]] auto start(this Link& self) -> bool {
            auto const& config = self.config_;
            ControlOutput output;
            if (config.server) return self.assign({}) && self.control(output.routes(self.routes_));
            self.local_ = config.local;
            if (!config.system) self.routes_ = config.routes;
            if (!self.local_.empty() && !self.publish()) return false;
            auto need = [&](std::uint8_t family) {
                if (!config.system) return self.local_.empty();
                return std::ranges::find(config.routes, family, address_family) != config.routes.end() &&
                    std::ranges::find(self.local_, family, address_family) == self.local_.end();
            };
            auto request = self.requests_.start(need(4), need(6));
            return !request.count || self.control(output.addresses(Capsule::request, request.view()));
        }

        [[nodiscard]] auto withdraw(this Link& self) -> bool {
            if (std::exchange(self.withdrawn_, true)) return true;
            self.pending_report_.clear();
            nx_ip_network network{.revision = ++self.revision_, .mtu = self.config_.mtu, .flags = NX_IP_WITHDRAWN};
            if (self.host_->publish(self.host_->context, self.generation_, &network)) return false;
            if (!self.config_.server) return true;
            static constexpr std::uint8_t empty[]{1, 0, 3, 0};
            return self.control(empty);
        }

        [[nodiscard]] auto writable(this Link& self) -> bool {
            if (self.pending_report_.empty()) return true;
            auto result = send_packet(self.port_, self.stream_, self.pending_report_, true);
            if (result == NX_QUIC_OK) self.pending_report_.clear();
            return result >= NX_QUIC_OK;
        }

        [[nodiscard]] auto incoming(this Link& self, Capsule kind, Bytes bytes) -> bool {
            if (self.withdrawn_) return true;
            switch (kind) {
            case Capsule::assign: return self.update_addresses(bytes);
            case Capsule::routes: return self.update_routes(bytes);
            case Capsule::request: {
                auto requests = self.history_.requests(bytes, self.config_.server);
                return requests && (!self.config_.server || self.assign(requests->view()));
            }
            case Capsule::datagram: break;
            default: return true;
            }
            if (!self.revision_) return true;
            auto packet = inspect(bytes);
            if (!packet || !self.permits(*packet, true)) return true;
            if (bytes.size() > self.config_.mtu) {
                if (self.config_.server || !self.config_.system) return true;
                auto now = self.config_.keys.monotonic_ns() / 1000000;
                if (now < self.next_mtu_report_ || !self.pending_report_.empty()) return true;
                std::array<std::uint8_t, 1280> storage;
                auto response = packet_too_big(*packet, bytes, self.config_.mtu, storage);
                if (response.empty()) return true;
                self.next_mtu_report_ = now + 100;
                auto result = send_packet(self.port_, self.stream_, response, true);
                if (result == NX_QUIC_BLOCKED) self.pending_report_.assign_range(response);
                return result >= NX_QUIC_OK;
            }
            nx_ip_packet payload{bytes.data(), bytes.size(), packet->family};
            return self.host_->emit_ip(self.host_->context, self.generation_, self.revision_, &payload, 1) >= 0;
        }

        [[nodiscard]] auto send(this Link& self, std::uint64_t revision, std::span<nx_ip_packet const> packets) -> int {
            if (revision != self.revision_ || !revision || self.withdrawn_) return 0;
            int count = 0;
            for (auto const& item : packets) {
                if (!item.data || !item.length || item.length > self.config_.mtu)
                    return count ? count : NX_QUIC_DENIED;
                Bytes bytes(item.data, item.length);
                auto packet = inspect(bytes);
                if (!packet || item.family != packet->family || !self.permits(*packet, false))
                    return count ? count : NX_QUIC_DENIED;
                auto result = send_packet(self.port_, self.stream_, bytes, true);
                if (result == NX_QUIC_BLOCKED) break;
                if (result < 0) return count ? count : NX_QUIC_ERROR;
                ++count;
            }
            return count;
        }
    };
}
