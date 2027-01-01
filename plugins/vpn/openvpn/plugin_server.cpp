module;
#include <nexus/protocol_ip_listener.h>
module plugin.openvpn.server;
import std;
import plugin.openvpn.tunnel;

namespace ovpn {
    auto Server::admit(nx_ip_link const& link, std::uint64_t now) -> Connection* {
        if (stopped_ || pending_ >= pending_limit) return nullptr;
        auto sid = session_id(cfg_.api);
        if (!sid) return nullptr;
        auto connection = std::make_unique<Connection>(link, *this, sid, now);
        if (connection->tunnel.closed()) return nullptr;
        auto [it, inserted] = links_.try_emplace(Address(link), std::move(connection));
        if (!inserted) return nullptr;
        auto& accepted = *it->second;
        accepted.alarm = schedule_.emplace(accepted.tunnel.deadline(now), &accepted);
        ++pending_;
        return &accepted;
    }

    auto Server::schedule(Connection& connection, std::uint64_t deadline) -> void {
        auto alarm = schedule_.extract(connection.alarm);
        alarm.key() = deadline;
        connection.alarm = schedule_.insert(std::move(alarm));
    }

    auto Server::accept(std::uint64_t id, std::uint64_t now) -> int {
        return id && cfg_.handshake.transport == Transport::tcp && admit({.stream = id}, now) ? 0 : -1;
    }

    auto Server::disconnected(std::uint64_t id) -> void {
        if (!id) return;
        auto it = links_.find(Address(nx_ip_link{.stream = id}));
        if (it != links_.end()) remove(*it->second);
    }

    auto Server::remove(Connection& connection) -> void {
        schedule_.erase(connection.alarm);
        if (connection.announced) {
            leases_[rank(connection.tunnel.peer())] = nullptr;
            report(connection, NX_IP_DEPARTED);
        } else --pending_;
        links_.erase(Address(connection.link));
    }

    auto Server::stop() -> void {
        stopped_ = true;
        while (!links_.empty()) remove(*links_.begin()->second);
    }

    auto Server::report(Connection const& connection, std::uint32_t events) -> void {
        auto const& tunnel = connection.tunnel;
        nx_ip_identity identity{.peer_id = tunnel.peer(), .events = events};
        if (events & (NX_IP_JOINED | NX_IP_REKEYED)) {
            auto cipher = tunnel.cipher();
            identity.cipher = cipher == Cipher::aes_128_gcm ? NX_AES_128_GCM :
                cipher == Cipher::aes_256_gcm ? NX_AES_256_GCM : NX_CHACHA20_POLY1305;
            identity.key_id = tunnel.key_id();
            auto user = tunnel.username();
            identity.principal = {user.data(), user.size()};
            if (auto const& cn = tunnel.certificate()) {
                identity.events |= NX_IP_CERT_VERIFIED;
                identity.certificate_name = {cn->data(), cn->size()};
            }
        }
        transport_.observe(host_.context, &identity);
    }

    auto Server::transmit(Connection& connection, Packet ip, std::uint64_t now, bool routed) -> bool {
        if (ip.empty() || ip.size() > 65535) return false;
        auto size = ip.size() + kDataV2Overhead + 2;
        if (ciphertext_.size() < size) ciphertext_.resize(size);
        auto n = connection.tunnel.seal(ciphertext_, ip, now);
        auto flags = NX_IP_SEND_DATA | (routed ? NX_IP_SEND_ROUTED : 0u);
        return n && transport_.send(host_.context, &connection.link, ciphertext_.data(), *n, flags) == 1;
    }

    auto Server::send(std::uint64_t revision, std::span<nx_ip_packet const> packets, std::uint64_t now) -> int {
        auto* connection = lookup(revision);
        if (!connection || stopped_) return 0;
        int count{};
        for (auto const& ip : packets) {
            if (!ip.data || !ip.length || (ip.data[0] >> 4) != ip.family ||
                !transmit(*connection, {ip.data, ip.length}, now)) break;
            ++count;
        }
        return count;
    }

    auto Server::route(Connection& connection, Packet ip, std::uint64_t now) -> void {
        struct Reply {
            Server& server;
            Connection& connection;
            std::uint64_t now;
        } context{*this, connection, now};
        auto reply = [](void* user, nx_ip_packet const* response) noexcept -> int {
            auto& r = *static_cast<Reply*>(user);
            if (!response || !response->data || !response->length) return 0;
            return r.server.transmit(r.connection, {response->data, response->length}, r.now);
        };
        nx_ip_packet packet{ip.data(), ip.size(), static_cast<std::uint8_t>(ip[0] >> 4)};
        auto id = connection.tunnel.peer();
        auto* peer = lookup(pool_.destination(ip));
        auto stages = NX_IP_DELIVER_LOCAL | (peer ? 0u : NX_IP_DELIVER_FALLBACK);
        if (transport_.deliver(host_.context, id, &packet, stages, reply, &context) || !peer) return;
        if (!transmit(*peer, ip, now, true))
            (void)transport_.deliver(host_.context, id, &packet, NX_IP_DELIVER_FALLBACK, reply, &context);
    }

    auto Server::handle(Connection& connection, Outcome out, std::uint64_t) -> bool {
        auto& tunnel = connection.tunnel;
        for (auto const& wire : out.wire) {
            if (connection.link.stream) {
                auto framed = encode_tcp_frame(wire);
                if (!framed || transport_.send(host_.context, &connection.link, framed->data(), framed->size(), 0) != 1)
                    return false;
            } else {
                // Control datagrams are retained by the retransmission window.
                (void)transport_.send(host_.context, &connection.link, wire.data(), wire.size(), 0);
            }
        }
        if (out.established && !connection.announced && tunnel.established()) {
            auto index = rank(tunnel.peer());
            if (index >= leases_.size()) leases_.resize(index + 1);
            leases_[index] = &connection;
            connection.announced = true;
            --pending_;
            report(connection, NX_IP_JOINED);
        }
        if (out.rekeyed) report(connection, NX_IP_REKEYED | (out.token ? NX_IP_TOKEN_USED : 0));
        if (out.exit) report(connection, NX_IP_PEER_EXIT);
        if (out.invalid_source) report(connection, NX_IP_INVALID_SOURCE);
        return !tunnel.closed();
    }

    auto Server::packet(Connection& connection, nx_ip_link const& link, Packet wire, std::uint64_t now) -> bool {
        if (wire.empty()) return true;
        auto& tunnel = connection.tunnel;
        if ((wire.front() >> 3) != std::to_underlying(Opcode::data_v2))
            return handle(connection, tunnel.input(wire, now), now);
        bool moved = !link.stream && Address(link) != Address(connection.link);
        if (moved && links_.contains(Address(link))) return true;
        if (plaintext_.size() < wire.size()) plaintext_.resize(wire.size());
        Outcome out;
        auto ip = tunnel.open(wire, plaintext_, now, out);
        if (moved && out.authenticated) {
            auto node = links_.extract(Address(connection.link));
            node.key() = Address(link);
            connection.link = link;
            links_.insert(std::move(node));
        }
        if (!ip.empty()) route(connection, ip, now);
        return handle(connection, std::move(out), now);
    }

    auto Server::receive(nx_ip_link const& link, Packet data, std::uint64_t now, std::uint64_t& next_ns) -> int {
        next_ns = never;
        if (stopped_ || (cfg_.handshake.transport == Transport::tcp) != (link.stream != 0)) return -1;
        if (data.empty()) return 0;
        auto op = static_cast<Opcode>(data.front() >> 3);
        Connection* connection{};
        if (!link.stream && op == Opcode::data_v2) {
            if (data.size() < kDataV2Overhead) return 0;
            connection = by_peer(read_be<std::uint32_t>(data) & 0xffffffu);
            if (!connection) return 0;
        } else {
            auto it = links_.find(Address(link));
            if (it != links_.end()) connection = it->second.get();
            else {
                if (link.stream) return -1;
                if ((data[0] & 7) || (op != Opcode::control_hard_reset_client_v3 &&
                    (op != Opcode::control_hard_reset_client_v2 || cfg_.protection == Protection::tls_crypt_v2))) return 0;
                connection = admit(link, now);
                if (!connection) return 0;
            }
        }
        auto dispatch = [&](Packet wire) { return packet(*connection, link, wire, now); };
        bool live = link.stream ? connection->frames.feed(data, dispatch) : dispatch(data);
        if (!live || (!link.stream && !connection->tunnel.started())) {
            remove(*connection);
            return link.stream ? -1 : 0;
        }
        // An active peer usually postpones its idle deadline. Leave its
        // timer alone until that deadline, and advance only for earlier work.
        auto deadline = connection->tunnel.deadline(now);
        if (deadline < connection->alarm->first) schedule(*connection, deadline);
        next_ns = nanos(schedule_.begin()->first);
        return 0;
    }

    auto Server::rekey(std::uint32_t peer_id, std::uint64_t now) -> int {
        auto* connection = by_peer(peer_id);
        if (!connection) return -1;
        if (!handle(*connection, connection->tunnel.rekey(now), now)) {
            if (connection->link.stream) transport_.drain(host_.context, connection->link.stream);
            remove(*connection);
            return -1;
        }
        schedule(*connection, connection->tunnel.deadline(now));
        return 0;
    }

    auto Server::poll(std::uint64_t now, std::uint64_t& next_ns) -> int {
        next_ns = never;
        if (stopped_) return 0;
        while (!schedule_.empty() && schedule_.begin()->first <= now) {
            auto& connection = *schedule_.begin()->second;
            auto& tunnel = connection.tunnel;
            auto deadline = tunnel.deadline(now);
            if (deadline <= now) {
                if (!handle(connection, tunnel.tick(now), now)) {
                    if (connection.link.stream) transport_.drain(host_.context, connection.link.stream);
                    remove(connection);
                    continue;
                }
                deadline = tunnel.deadline(now);
            }
            schedule(connection, std::max(now + 1, deadline));
        }
        if (!schedule_.empty()) next_ns = nanos(schedule_.begin()->first);
        return 0;
    }
}
