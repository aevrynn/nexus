module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
#include <proxy/proxy_macros.h>
export module relay.http3_datagrams.network;
import std;
import proxy.v5;
import capy;
import relay.http3_datagrams.binding;

export namespace relay::http3_datagrams {
    // All borrowed network views are copied before returning from publish.
    struct Network {
        std::uint64_t revision = 0;
        std::uint16_t mtu = 0;
        std::vector<nx_ip_prefix> addresses;
        std::vector<nx_ip_route> routes;
        bool withdrawn = false;

        // This port also supports listeners without an L3 multiplexer.
        template<class Mux>
        auto apply(this Network const& self, Mux& mux, std::uint64_t& revision) -> bool {
            if (revision == self.revision) return false;
            using Endpoint = std::remove_cvref_t<decltype(mux.endpoint())>;
            Endpoint next{.has_v4 = false, .mtu = self.mtu};
            for (auto const& item : self.addresses) {
                if (item.address.family == 4 && !next.has_v4) {
                    next.has_v4 = true;
                    std::copy_n(item.address.bytes, 4, next.local_v4.begin());
                }
                if (item.address.family == 6 && !next.has_v6) {
                    next.has_v6 = true;
                    std::ranges::copy(item.address.bytes, next.local_v6.begin());
                }
            }
            // Even an identical final address may have been withdrawn and
            // regranted between two driver turns. Never reuse such flows.
            mux.reset_flows();
            mux.set_endpoint(next);
            revision = self.revision;
            return true;
        }

        [[nodiscard]] auto replace(this Network& self, nx_ip_network const& view) -> bool {
            if (view.revision <= self.revision || view.mtu < 68 ||
                (view.address_count && !view.addresses) || (view.include_count && !view.include) ||
                view.exclude_count || view.outer_peer_count || view.dns_server_count || view.search_domain_count ||
                (view.flags & ~NX_IP_WITHDRAWN)) return false;
            for (auto const& item : std::span(view.addresses, view.address_count)) {
                if (item.address.family == 4 ? item.prefix > 32 :
                    item.address.family != 6 || item.prefix > 128 || view.mtu < 1280) return false;
            }
            for (auto const& item : std::span(view.include, view.include_count)) {
                auto family = item.start.address.family;
                if ((family != 4 && family != 6) ||
                    (!item.end.family && item.start.prefix > (family == 4 ? 32 : 128)) ||
                    (item.end.family && (family != item.end.family ||
                        std::memcmp(item.start.address.bytes, item.end.bytes, family == 4 ? 4 : 16) > 0)))
                    return false;
            }
            self.revision = view.revision;
            self.mtu = view.mtu;
            self.withdrawn = view.flags & NX_IP_WITHDRAWN;
            self.addresses.clear();
            self.routes.clear();
            if (!self.withdrawn) {
                self.addresses.append_range(std::span(view.addresses, view.address_count));
                self.routes.append_range(std::span(view.include, view.include_count));
            }
            return true;
        }
    };

    using Packet = std::vector<std::uint8_t>;
    enum class Write { sent, blocked, failed };
    PRO_DEF_MEM_DISPATCH(Open, open);
    PRO_DEF_MEM_DISPATCH(Close, close);
    PRO_DEF_MEM_DISPATCH(Healthy, healthy);
    PRO_DEF_MEM_DISPATCH(Read, read);
    PRO_DEF_MEM_DISPATCH(WritePacket, write);
    PRO_DEF_MEM_DISPATCH(DeviceName, device_name);
    PRO_DEF_MEM_DISPATCH(SetWake, set_wake);

    struct DeviceFacade : pro::facade_builder
        ::add_convention<Open, bool(Network const&)>
        ::add_convention<Close, void() noexcept>
        ::add_convention<Healthy, bool() const noexcept>
        ::add_convention<Read, std::optional<std::size_t>(std::span<std::uint8_t>) noexcept>
        ::add_convention<WritePacket, Write(Bytes) noexcept>
        ::add_convention<DeviceName, std::string() const>
        ::add_convention<SetWake, void(void(*)(void*) noexcept, void*) noexcept>
        ::build {};
    using Device = pro::proxy<DeviceFacade>;

    struct Notification {
        void* context = nullptr;
        void (*notify)(void*) noexcept = nullptr;
        auto operator()() const noexcept -> void { if (notify) notify(context); }
    };

    // Bound on one executor. Queued packets belong to one revision and are
    // invalidated before a new revision becomes visible to a device or mux.
    class PacketPort {
        Device* device_ = nullptr;
        std::deque<Packet> ingress_;
        bool opened_ = false;
        Notification notify_, revision_;
        nx_ip_host_v1 api_{};
        std::uint64_t generation_;
        std::size_t bytes_ = 0;
        Packet scratch_;
        std::size_t pending_ = 0;

        auto publish(this PacketPort& self, nx_ip_network const& view) -> int {
            Network next{.revision = self.network.revision};
            if (!next.replace(view)) return -1;
            if (self.device_) {
                Packet scratch;
                if (!next.withdrawn) scratch.resize(next.mtu + 1);
                auto& device = *self.device_;
                auto was_open = std::exchange(self.opened_, false);
                if (was_open) device->close();
                if (!next.withdrawn) {
                    auto open = [&](Network const& state) noexcept {
                        try { return device->open(state); }
                        catch (...) { return false; }
                    };
                    if (!open(next)) {
                        device->close();
                        if (was_open) {
                            self.opened_ = open(self.network);
                            self.failed = !self.opened_;
                            if (self.failed) self.notify_();
                        }
                        return -1;
                    }
                    self.opened_ = true;
                }
                self.scratch_ = std::move(scratch);
            }
            self.network = std::move(next);
            self.ingress_.clear();
            self.pending_ = 0;
            self.revision_();
            self.notify_();
            return 0;
        }

        auto emit(this PacketPort& self, std::uint64_t revision, std::span<nx_ip_packet const> packets) -> int {
            if (self.network.revision != revision || self.network.withdrawn) return 0;
            int count = 0;
            for (auto const& packet : packets) {
                if (!packet.data || !packet.length || packet.length > self.network.mtu ||
                    (packet.data[0] >> 4) != packet.family) return count ? count : -1;
                Bytes bytes(packet.data, packet.length);
                if (self.device_ && self.ingress_.empty()) {
                    auto result = (*self.device_)->write(bytes);
                    if (result == Write::failed) return count ? count : -1;
                    if (result == Write::sent) {
                        ++count;
                        self.bytes_ += packet.length;
                        continue;
                    }
                }
                if (self.ingress_.size() == (self.device_ ? 8 : 256)) break;
                self.ingress_.emplace_back(bytes.begin(), bytes.end());
                ++count;
            }
            if (count) self.notify_();
            return count;
        }

    public:
        Network network;
        bool failed = false;

        PacketPort(Device* device, Notification notify, Notification revision,
                   std::uint64_t generation, std::uint32_t flags)
            : device_(device), notify_(notify), revision_(revision), generation_(generation) {
            api_ = {
                .version = NX_IP_HOST_ABI, .size = sizeof(nx_ip_host_v1), .flags = flags,
                .context = this, .deadline_ms = UINT64_MAX,
                .publish = [](void* raw, std::uint64_t id, nx_ip_network const* view) noexcept -> int {
                    auto& self = *static_cast<PacketPort*>(raw);
                    if (!view || self.generation_ != id) return -1;
                    try { return self.publish(*view); }
                    catch (...) { return -1; }
                },
                .emit_ip = [](void* raw, std::uint64_t id, std::uint64_t revision,
                              nx_ip_packet const* packets, std::size_t count) noexcept -> int {
                    auto& self = *static_cast<PacketPort*>(raw);
                    if (self.generation_ != id || !count) return 0;
                    if (!packets || count > std::numeric_limits<int>::max()) return -1;
                    try { return self.emit(revision, {packets, count}); }
                    catch (...) { return -1; }
                },
                .wake = [](void* raw, std::uint64_t id) noexcept {
                    auto& self = *static_cast<PacketPort*>(raw);
                    if (self.generation_ == id) self.notify_();
                },
                .fail = [](void* raw, std::uint64_t id) noexcept {
                    auto& self = *static_cast<PacketPort*>(raw);
                    if (self.generation_ == id) { self.failed = true; self.notify_(); }
                }
            };
        }
        PacketPort(PacketPort const&) = delete;
        auto operator=(PacketPort const&) -> PacketPort& = delete;
        ~PacketPort() { if (opened_) (*device_)->close(); }

        auto api(this PacketPort const& self) noexcept -> nx_ip_host_v1 const* { return &self.api_; }
        auto generation(this PacketPort const& self) noexcept -> std::uint64_t { return self.generation_; }
        auto received(this PacketPort& self) noexcept -> std::size_t { return std::exchange(self.bytes_, 0); }
        auto receive(this PacketPort& self) noexcept -> std::optional<Packet> {
            if (self.ingress_.empty()) return {};
            auto result = std::move(self.ingress_.front());
            self.ingress_.pop_front();
            return result;
        }

        // At most a small ready burst per request. A blocked packet stays
        // pinned until the next opportunity or a revision change.
        template<class Send>
        auto poll(this PacketPort& self, Send send) -> bool {
            if (!self.opened_) return !self.failed;
            while (!self.ingress_.empty()) {
                auto result = (*self.device_)->write(self.ingress_.front());
                if (result == Write::failed) return false;
                if (result == Write::blocked) break;
                self.bytes_ += self.ingress_.front().size();
                self.ingress_.pop_front();
            }
            for (unsigned i = 0; i < 8; ++i) {
                if (!self.pending_) {
                    auto read = (*self.device_)->read(self.scratch_);
                    if (!read) return false;
                    if (*read > self.network.mtu) continue;
                    if (!*read) break;
                    self.pending_ = *read;
                }
                auto accepted = send(Bytes(self.scratch_).first(self.pending_));
                if (accepted == NX_QUIC_DENIED) { self.pending_ = 0; continue; }
                if (accepted < 0) return false;
                if (!accepted) break;
                self.pending_ = 0;
            }
            return !self.failed;
        }
    };
}
