// Datagram tunnel slots, FakeIP alias state, and associated UDP helpers.
module relay:session_udp_alias_tunnel;
import std;
import capy;
import corosio;
import containers.lru_slab;
import containers.swiss_group;
import net.datagram_frame;
import net.lazy_readers;
import relay.request_backend;
import proxy.v5;
import rules;
import net.udp_association;
import net.associated_udp_ingress;
import net.associated_udp_route;
import net.udp_authorization;
import net.packet_channel;
import :types;
import :tunnel_facade;
import :session_interface;
import :session_udp_types;

namespace relay::session_udp_detail {
#ifdef NEXUS_ENABLE_FAKEIP
    struct AliasDatagramTunnels {
        static constexpr std::size_t limit = alias_udp_slots;
        using Readers = net::LazyReaders;
        enum class Send { dropped, forwarded, retry };

        struct AliasKey {
            net::associated_udp::UdpPeer alias, target;
            std::size_t outbound = 0;
            auto operator==(AliasKey const&) const noexcept -> bool = default;
        };

        struct AliasKeyHash {
            auto operator()(AliasKey const& k) const noexcept -> std::size_t {
                auto hash_peer = [](net::associated_udp::UdpPeer const& p) noexcept -> std::uint64_t {
                    return containers::mul_mix64(
                        containers::fast_hash_u64((static_cast<std::uint64_t>(p.family) << 16) | p.port),
                        containers::fast_hash_bytes(std::span<std::uint8_t const>(p.address.data(), p.family == 6 ? 16u : 8u)));
                };
                auto h = containers::mul_mix64(containers::fast_hash_u64(static_cast<std::uint64_t>(k.outbound)), hash_peer(k.alias));
                return static_cast<std::size_t>(containers::mul_mix64(h, hash_peer(k.target)));
            }
        };

        struct Relay {
            net::associated_udp::UdpIngress& ingress;
            net::associated_udp::UdpPeer alias, target;
            std::size_t outbound;
            std::shared_ptr<void> lease;
            pro::proxy<TunnelFacade> tunnel;
            net::UdpAuthorization authorization;
            net::DatagramFraming framing;
            net::NativePacketPort native;
            ChannelStream packet_stream;
            std::unique_ptr<net::PacketChannel<ChannelStream>> channel;
            Clock::time_point touched = Clock::now();
            std::optional<Clock::time_point> deadline;
            std::vector<std::uint8_t> tx_frame;
            bool reader_requested = false, reader_finished = false, closing = false;

            Relay(net::associated_udp::UdpIngress& owner, net::associated_udp::UdpTunnelPacket const& packet)
                : ingress(owner), alias(packet.alias->endpoint), target(packet.target),
                  outbound(packet.outbound), lease(packet.alias->lease) {}

            auto cancel() noexcept -> void {
                if (closing) return;
                closing = true;
                ingress.interrupt_replies();
                if (channel) {
                    channel->cancel();
                    return;
                }
                if (tunnel) tunnel->cancel();
            }
        };

        struct Entry {
            std::shared_ptr<Relay> relay;
            capy::async_event ready;
        };

        net::associated_udp::UdpIngress& ingress_;
        containers::LruSlab<AliasKey, Entry, AliasKeyHash> slab_;
        std::size_t reader_base_ = ordinary_udp_slots;

        explicit AliasDatagramTunnels(net::associated_udp::UdpIngress& ingress, std::size_t soft_cap = limit,
                                 std::size_t reader_base = ordinary_udp_slots) noexcept
            : ingress_(ingress), slab_(soft_cap), reader_base_(reader_base) {}

        [[nodiscard]] auto size() const noexcept -> std::size_t { return slab_.size(); }
        [[nodiscard]] auto soft_cap() const noexcept -> std::size_t { return slab_.soft_cap(); }

        auto cancel() noexcept -> void {
            slab_.for_each([](std::uint32_t, AliasKey const&, Entry& entry) noexcept {
                if (entry.relay) entry.relay->cancel();
                entry.ready.set();
            });
        }

        auto expire(Clock::time_point now) noexcept -> void {
            using namespace std::chrono_literals;
            slab_.for_each_lru_to_mru([&](std::uint32_t, AliasKey const&, Entry& entry) noexcept {
                if (!entry.relay) return;
                auto& relay = *entry.relay;
                if (relay.deadline ? now >= *relay.deadline : now - relay.touched >= 60s)
                    relay.cancel();
            });
        }

        auto send(Session& session, io::io_context& context, Readers& readers,
            net::associated_udp::UdpTunnelPacket const& packet, TunnelFactory const& factory) -> capy::task<Send> {
            auto const& alias = *packet.alias;
            AliasKey key{alias.endpoint, packet.target, packet.outbound};
            std::uint32_t slot_idx = 0;
            if (auto hit = slab_.find_index_and_touch(key)) {
                slot_idx = *hit;
            } else if (auto fresh = slab_.emplace(key)) {
                slot_idx = *fresh;
            } else {
                auto recycled = slab_.rekey_lru(key, [](std::uint32_t, AliasKey const&, Entry& victim) noexcept {
                    if (victim.relay) victim.relay->cancel();
                    victim.relay.reset();
                    victim.ready.clear();
                });
                if (!recycled) co_return Send::dropped;
                slot_idx = *recycled;
            }
            auto& entry = slab_.slot_value(slot_idx);
            if (!entry.relay || (entry.relay->closing && !entry.relay->deadline))
                entry.relay = std::make_shared<Relay>(ingress_,packet);
            auto relay_ptr = entry.relay;
            if (relay_ptr->closing) co_return Send::dropped;
            auto& relay = *relay_ptr;
            auto until = packet.deadline;
            if (!relay.tunnel)
                until = std::min(until, Clock::now() + std::chrono::milliseconds(factory.timeout_ms));
            relay.deadline = until;
            struct Finish {
                Entry& entry;
                std::shared_ptr<Relay> relay;
                ~Finish() {
                    relay->deadline.reset();
                    if (!relay->reader_requested || relay->reader_finished) {
                        relay->cancel();
                        if (entry.relay == relay) entry.relay.reset();
                    }
                }
            } finish{entry, relay_ptr};
            auto active = [&] { return !session.closed && !relay.closing && Clock::now() < until; };
            if (!relay.tunnel) {
                relay.tunnel = factory(session, context);
                if (!relay.tunnel) co_return Send::dropped;
                auto transport = relay.tunnel->packet_transport();
                if (transport.kind == net::PacketTransportKind::none || !active()) co_return Send::dropped;
                auto connected = co_await relay.tunnel->connect_packets(packet_address(relay.target), until);
                if (connected != TunnelConnectResult::connected || !active()) co_return Send::dropped;
                relay.native = transport.native;
                if (transport.kind == net::PacketTransportKind::framed) {
                    relay.framing = transport.framing;
                    if (transport.preface) {
                        net::PacketPreface preface;
                        auto request = preface.write(*transport.preface, packet_address(relay.target), false);
                        if (request.empty() || !co_await relay.tunnel->send(request) || !active()) co_return Send::dropped;
                    }
                } else if (transport.kind == net::PacketTransportKind::channel) {
                    relay.packet_stream = {&relay.tunnel, &relay.deadline, &session.closed};
                    relay.channel = std::make_unique<net::PacketChannel<ChannelStream>>(relay.packet_stream, transport);
                    if (!relay.channel->active()) co_return Send::dropped;
                }
                if (!readers.request(reader_base_ + slot_idx)) co_return Send::dropped;
                relay.reader_requested = true;
                entry.ready.set();
            }
            if (!active()) co_return Send::dropped;
            auto credit = session.reserve_principal_datagram(true, packet.packet.data.size());
            if (!credit) co_return Send::dropped;
            if (relay.channel) {
                credit->submit();
                auto write = co_await relay.channel->send(packet_address(relay.target), packet.packet.data);
                auto sent = write ? Send::forwarded :
                    write.error() == net::PacketError::rotate ? Send::retry : Send::dropped;
                if (sent == Send::forwarded) credit->complete(packet.packet.data.size());
                else if (sent == Send::retry) credit->complete(0);
                if (sent == Send::forwarded && active()) {
                    session.count_traffic(true, packet.packet.data.size(), true, packet.outbound);
                    relay.touched = Clock::now();
                    co_return sent;
                }
                relay.cancel();
                co_return sent == Send::retry ? sent : Send::dropped;
            }
            auto destination = packet_address(relay.target);
            if (!relay.native && !net::encode_datagram_into(relay.tx_frame, relay.framing, destination, packet.packet.data))
                co_return Send::dropped;
            auto token = relay.authorization.begin(relay.target);
            if (!token) co_return Send::dropped;
            credit->submit();
            auto sent = relay.native ? co_await relay.native.send(destination, packet.packet.data)
                                     : co_await relay.tunnel->send(relay.tx_frame);
            if (sent) {
                credit->complete(packet.packet.data.size());
                session.count_traffic(true, packet.packet.data.size(), true, packet.outbound);
            }
            sent = sent && active();
            (void)relay.authorization.finish(*token, sent);
            if (!sent) {
                relay.cancel();
                co_return Send::dropped;
            }
            relay.touched = Clock::now();
            co_return Send::forwarded;
        }

        static auto read_channel(Session& session, net::associated_udp::UdpIngress& ingress, Relay& relay) -> capy::task<> {
            while (!session.closed && !relay.closing) {
                auto event = co_await relay.channel->read();
                if (!event) co_return;
                while (!session.closed && !relay.closing) {
                    auto queued = ingress.queue_tunnel_reply(relay.alias, event->payload, relay.outbound);
                    if (!queued) co_return;
                    if (*queued != net::associated_udp::UdpReplyStatus::busy) {
                        if (*queued == net::associated_udp::UdpReplyStatus::queued) relay.touched = Clock::now();
                        break;
                    }
                    auto [error] = co_await ingress.wait_reply_space();
                    if (error) co_return;
                }
            }
        }

        auto read(Session& session, net::associated_udp::UdpIngress& ingress, Readers& readers, std::size_t index)
            -> capy::task<capy::results<>> {
            auto& entry = slab_.slot_value(static_cast<std::uint32_t>(index));
            while (!session.closed && !readers.stopped()) {
                auto relay = entry.relay;
                if (!relay || !relay->reader_requested || relay->reader_finished) {
                    entry.ready.clear();
                    if (entry.relay && entry.relay->reader_requested && !entry.relay->reader_finished) continue;
                    auto [error] = co_await entry.ready.wait();
                    if (error) session.close();
                    continue;
                }
                if (relay->channel) co_await read_channel(session, ingress, *relay);
                else
                    co_await read_addressed_replies(session, ingress, relay->tunnel, relay->authorization, relay->framing, relay->native,
                        relay->outbound, packet_address(relay->target), &relay->alias, &relay->closing, &relay->touched);
                relay->cancel();
                relay->reader_finished = true;
                if (!relay->deadline && entry.relay == relay) entry.relay.reset();
            }
            co_return capy::results<>{};
        }
    };

    struct UdpFakeIpLease {
        std::unique_ptr<dns::FakeIpShared::Target> target;
        ~UdpFakeIpLease() {
            if (target) try { (void)target->release(); } catch (...) {}
        }
    };

    auto udp_fakeip_target(Session& session, net::associated_udp::UdpDatagram const& packet)
        -> std::expected<dns::SharedFakeIpRequest, dns::FakeIpRegistryError>;
    auto udp_fakeip_domain(net::associated_udp::UdpDatagram packet, net::ProxyAddress const& request) -> net::associated_udp::UdpDatagram;
    auto udp_send_alias(Session& session, io::io_context& context, net::associated_udp::UdpIngress& ingress, UdpResolution& resolution,
        net::associated_udp::UdpDatagram const& domain, std::span<io::endpoint const> endpoints,
        std::shared_ptr<UdpFakeIpLease> const& lease,
        std::optional<std::size_t> rule = {}, std::size_t outbound = 0, std::uint16_t dial_port = 0) -> capy::task<void>;
#endif

    struct DatagramTunnels {
        net::RoutedDatagramSlots<DatagramTunnelSlot, routed_udp_slots> routed;
        net::FixedDatagramSlots<DatagramTunnelSlot, net::associated_udp::UdpPeer, fixed_udp_slots> fixed;
        net::LazyReaders readers;
#ifdef NEXUS_ENABLE_FAKEIP
        std::unique_ptr<AliasDatagramTunnels> aliases;
        std::size_t alias_cap = alias_udp_slots;
#endif
        std::optional<Clock::time_point> active_deadline;

        explicit DatagramTunnels(std::size_t routed_cap = routed_udp_slots, std::size_t fixed_cap = fixed_udp_slots,
            [[maybe_unused]] std::size_t aliases_cap = alias_udp_slots) noexcept
            : routed(routed_cap), fixed(fixed_cap),
#ifdef NEXUS_ENABLE_FAKEIP
              readers(routed_cap + fixed_cap + aliases_cap), alias_cap(aliases_cap)
#else
              readers(routed_cap + fixed_cap)
#endif
        {}

        [[nodiscard]] auto ordinary_limit() const noexcept -> std::size_t { return routed.soft_cap() + fixed.soft_cap(); }

        auto slot_at(std::size_t index) -> DatagramTunnelSlot& {
            return index < routed.soft_cap() ? routed.slot(index) : fixed.slot(index - routed.soft_cap());
        }

        auto cancel() noexcept -> void {
            readers.stop();
#ifdef NEXUS_ENABLE_FAKEIP
            if (aliases) aliases->cancel();
#endif
            auto close = [](DatagramTunnelSlot& slot) noexcept {
                if (slot.channel) slot.channel->cancel();
                else
                if (slot.tunnel) slot.tunnel->cancel();
                slot.readiness.set();
                slot.reader_done.set();
            };
            routed.for_each(close);
            fixed.for_each(close);
        }
    };

    auto datagram_tunnel_sender(Session& session, io::io_context& context, net::associated_udp::UdpIngress& ingress, DatagramTunnels& state)
        -> capy::task<capy::results<>>;
    auto datagram_tunnel_reader(Session& session, net::associated_udp::UdpIngress& ingress, DatagramTunnels& state, std::size_t index)
        -> capy::task<capy::results<>>;
}
