module;
#include "../../../include/nexus/protocol_ip_listener.h"
module relay.endpoints.ip_listener;
import std;
import capy;
import containers.flat_hash_map;
import corosio;
import platform.socket_fast_io;
import relay.endpoints.vpn_dns_registry;

namespace relay::endpoints {
    namespace {
        auto steady_ns() noexcept -> std::uint64_t {
            using namespace std::chrono;
            return static_cast<std::uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
        }
        auto endpoint(nx_socket_address const& addr) -> corosio::endpoint {
            if (addr.ip.family == 4) {
                corosio::ipv4_address::bytes_type bytes{};
                std::copy_n(addr.ip.bytes, 4, bytes.begin());
                return {corosio::ipv4_address(bytes), addr.port};
            }
            return {corosio::ipv6_address(std::to_array(addr.ip.bytes), addr.scope_id), addr.port};
        }
    }

    auto IpListenerHost::bind_host() -> void {
        static constexpr nx_ip_listener_host_v1 callbacks{
            NX_IP_LISTENER_HOST_ABI, sizeof(nx_ip_listener_host_v1),
            [](void* ctx, nx_ip_link const* link, std::uint8_t const* wire, std::size_t length,
               std::uint32_t flags) noexcept -> int {
                if (!link || !wire || !length || length > PTRDIFF_MAX) return -1;
                auto& self = *static_cast<IpListenerHost*>(ctx);
                auto status = self.transmit(*link, {wire, length});
                if (status != 1 || !(flags & NX_IP_SEND_DATA)) return status;
                self.data_tx_packets_.fetch_add(1, std::memory_order_relaxed);
                if ((flags & NX_IP_SEND_ROUTED) && self.callbacks_.on_peer_routed) {
                    try { self.callbacks_.on_peer_routed(); }
                    catch (...) { self.stop_event_.set(); }
                }
                return status;
            },
            [](void* ctx, std::uint64_t id) noexcept {
                auto& streams = static_cast<IpListenerHost*>(ctx)->streams_;
                if (auto it = streams.find(id); it != streams.end()) it->second->begin_tx_drain();
            },
            [](void* ctx, nx_ip_identity const* identity) noexcept {
                if (!identity) return;
                auto& self = *static_cast<IpListenerHost*>(ctx);
                try { self.observe(*identity); }
                catch (...) { self.stop_event_.set(); }
            },
            [](void* ctx, std::uint32_t peer_id, nx_ip_packet const* packet, std::uint32_t stages,
               nx_ip_reply send, void* session) noexcept -> int {
                if (!packet || !packet->data || !packet->length || packet->length > 65575 || !send ||
                    (packet->data[0] >> 4) != packet->family) return -1;
                auto& self = *static_cast<IpListenerHost*>(ctx);
                auto reply = [&](ListenerPacket ip) {
                    if (ip.empty()) return false;
                    nx_ip_packet view{ip.data(), ip.size(), static_cast<std::uint8_t>(ip.front() >> 4)};
                    return send(session, &view) == 1;
                };
                ListenerPacket ip(packet->data, packet->length);
                try {
                    if (stages & NX_IP_DELIVER_LOCAL) {
                        self.data_rx_packets_.fetch_add(1, std::memory_order_relaxed);
                        if (self.callbacks_.consume && self.callbacks_.consume(peer_id, ip, reply))
                            return 1;
                    }
                    if (!(stages & NX_IP_DELIVER_FALLBACK)) return 0;
                    if (self.callbacks_.fallback) self.callbacks_.fallback(ip, reply);
                    return 1;
                } catch (...) {
                    self.stop_event_.set();
                    return -1;
                }
            }
        };
        static constexpr nx_extension extension{NX_IP_LISTENER_HOST_EXTENSION, &callbacks};
        host_ = {.version = NX_IP_HOST_ABI, .size = sizeof(nx_ip_host_v1), .flags = binding_.flags,
                 .context = this, .deadline_ms = UINT64_MAX,
                 .wake = [](void* ctx, std::uint64_t generation) noexcept {
                     auto& host = *static_cast<IpListenerHost*>(ctx);
                     if (host.generation_ == generation) host.timer_.advance(0);
                 },
                 .fail = [](void* ctx, std::uint64_t generation) noexcept {
                     auto& host = *static_cast<IpListenerHost*>(ctx);
                     if (host.generation_ == generation) host.stop_event_.set();
                 },
                 .tls = binding_.tls.get(), .mtu = binding_.mtu, .extensions = &extension, .extension_count = 1};
    }

    auto IpListenerHost::observe(nx_ip_identity const& identity) -> void {
        auto events = identity.events;
        auto peer = identity.peer_id;
        if ((events & NX_IP_INVALID_SOURCE) && callbacks_.on_invalid) callbacks_.on_invalid();
        if (!(events & (NX_IP_JOINED | NX_IP_DEPARTED | NX_IP_PEER_EXIT | NX_IP_REKEYED))) return;
        {
            std::lock_guard guard(stats_mutex_);
            auto& stats = stats_data_;
            if (events & NX_IP_JOINED) {
                ++stats.active_clients;
                ++stats.handshakes_completed;
                if (events & NX_IP_CERT_VERIFIED) ++stats.mtls_verified_clients;
            }
            if ((events & NX_IP_DEPARTED) && stats.active_clients) --stats.active_clients;
            if (events & NX_IP_REKEYED) {
                ++stats.rekeys_completed;
                if (events & NX_IP_TOKEN_USED) ++stats.auth_token_rekeys;
            }
            if (events & NX_IP_PEER_EXIT) ++stats.exit_notifies_received;
            if (events & (NX_IP_JOINED | NX_IP_REKEYED)) {
                stats.last_negotiated_cipher = identity.cipher;
                stats.last_active_key_id = identity.key_id;
            }
        }
        if ((events & NX_IP_JOINED) && callbacks_.on_client_connected) {
            std::optional<std::string_view> cn;
            if (identity.certificate_name.data) cn.emplace(identity.certificate_name.data, identity.certificate_name.size);
            auto user = identity.principal;
            callbacks_.on_client_connected(peer, user.data ? std::string_view(user.data, user.size) : std::string_view{}, cn);
        }
        if ((events & NX_IP_DEPARTED) && callbacks_.on_client_disconnected) callbacks_.on_client_disconnected(peer);
    }

    auto IpListenerHost::stats() const -> IpListenerStats {
        std::lock_guard lock(stats_mutex_);
        auto current = stats_data_;
        current.data_rx_packets = data_rx_packets_.load(std::memory_order_relaxed);
        current.data_tx_packets = data_tx_packets_.load(std::memory_order_relaxed);
        return current;
    }

    auto IpListenerHost::addresses() const -> std::vector<nx_ip_prefix> {
        nx_ip_prefix const* addresses{};
        auto count = binding_.listener.addresses(binding_.configuration.get(), &addresses);
        if (!addresses || !count || count > PTRDIFF_MAX / sizeof(*addresses)) return {};
        return {addresses, addresses + count};
    }

    auto IpListenerHost::try_udp_fast_send(corosio::endpoint const& dest, ListenerPacket packet) noexcept
        -> platform::FastIoStatus {
        if (!udp_ || !udp_->is_open() || !platform::has_nonblock_udp_sendto()) return platform::FastIoStatus::unsupported;
        auto peer = to_socket_peer(dest);
        if (dest.is_v6()) peer.scope_id = static_cast<std::uint32_t>(dest.address().to_v6().scope_id());
        return platform::try_sendto_nonblock(platform::to_socket_handle(udp_->native_handle()), peer, std::as_bytes(packet)).status;
    }

    auto IpListenerHost::transmit(nx_ip_link const& link, ListenerPacket packet) -> int {
        if (stopped_flag_.load(std::memory_order_relaxed)) return -1;
        if (link.stream) {
            auto it = streams_.find(link.stream);
            if (it == streams_.end()) return -1;
            auto& peer = *it->second;
            if (peer.closed || peer.draining_tx) return -1;
            if (peer.tx_queue.size() >= 512) return 0;
            peer.tx_queue.emplace_back(packet.begin(), packet.end());
            peer.tx_event.set();
            return 1;
        }
        if (!udp_ || !link.remote.port || (link.remote.ip.family != 4 && link.remote.ip.family != 6)) return -1;
        auto dest = endpoint(link.remote);
        if (udp_tx_queue_.empty() && !udp_tx_in_flight_) {
            auto result = try_udp_fast_send(dest, packet);
            if (result == platform::FastIoStatus::ok) return 1;
            if (result == platform::FastIoStatus::error) return -1;
        }
        if (udp_tx_queue_.size() >= 1024) return 0;
        udp_tx_queue_.emplace_back(dest, std::vector<std::uint8_t>(packet.begin(), packet.end()));
        udp_tx_event_.set();
        return 1;
    }

    auto IpListenerHost::CrossTxResume::operator()() const noexcept -> void {
        auto self = std::move(host->cross_tx_keepalive_);
        auto& batch = self->draining_tx_;
        {
            std::lock_guard lock(self->cross_tx_mu_);
            std::swap(batch, self->cross_tx_q_);
            self->cross_tx_posted_.store(false, std::memory_order_release);
        }
        if (!self->stopped_flag_.load(std::memory_order_acquire)) {
            std::array<nx_ip_packet, ip_listener_batch> views;
            std::size_t i{};
            auto now = steady_ns();
            while (i < batch.entries.size()) {
                auto revision = batch.entries[i].revision;
                std::size_t n{};
                do {
                    auto& entry = batch.entries[i++];
                    auto* ip = batch.bytes.data() + entry.offset;
                    views[n++] = {ip, entry.length, static_cast<std::uint8_t>(ip[0] >> 4)};
                } while (i < batch.entries.size() && n < views.size() && batch.entries[i].revision == revision);
                (void)self->binding_.port.send_ip(self->worker_, revision, views.data(), n, now);
            }
        }
        batch.clear();
        self->active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
    }

    auto IpListenerHost::CrossTxDestroy::operator()() const noexcept -> void {
        if (auto self = std::move(host->cross_tx_keepalive_)) {
            self->cross_tx_posted_.store(false, std::memory_order_release);
            self->active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
        }
    }

    auto IpListenerHost::submit_tun(std::span<ListenerPacket const> packets) -> void {
        std::array<std::uint64_t, ip_listener_batch> revisions;
        std::array<nx_ip_packet, ip_listener_batch> views;
        while (!packets.empty()) {
            auto batch = packets.first(std::min(packets.size(), views.size()));
            packets = packets.subspan(batch.size());
            for (std::size_t i = 0; i < batch.size(); ++i) {
                auto ip = batch[i];
                views[i] = {ip.data(), ip.size(), static_cast<std::uint8_t>(ip.empty() ? 0 : ip.front() >> 4)};
            }
            std::lock_guard lock(cross_tx_mu_);
            if (stopped_flag_.load(std::memory_order_acquire) || !worker_) return;
            binding_.listener.resolve(worker_, views.data(), batch.size(), revisions.data());
            auto& q = cross_tx_q_;
            for (std::size_t i = 0; i < batch.size() && q.entries.size() < max_tun_pending; ++i) {
                if (!revisions[i] || batch[i].empty()) continue;
                q.entries.push_back({revisions[i], q.bytes.size(), batch[i].size()});
                q.bytes.append_range(batch[i]);
            }
            if (q.entries.empty() || cross_tx_posted_.exchange(true, std::memory_order_acq_rel)) continue;
            cross_tx_keepalive_ = shared_from_this();
            active_tasks_.fetch_add(1, std::memory_order_acq_rel);
            try { context_.get_executor().post(cross_tx_node_.item()); }
            catch (...) {
                cross_tx_keepalive_.reset();
                active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
                cross_tx_posted_.store(false, std::memory_order_release);
                q.clear();
            }
        }
    }
}
