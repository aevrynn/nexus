module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.server;
import std;
import plugin.shadowsocks.channel;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.packets;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.associations;
import plugin.shadowsocks.replay;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    class Server {
        Crypto crypto_;
        Secret key_;
        Block identity_;
        PacketKeys keys_;
        Associations sessions_;

    public:
        Server(Profile const& profile, Block identity, PacketKeys keys, std::size_t capacity)
            : crypto_(profile.crypto), key_(crypto_.copy(profile.key.get())), identity_(identity),
              keys_(std::move(keys)), sessions_(capacity) {}

        [[nodiscard]] auto sessions(this auto& self) noexcept -> decltype(auto) { return (self.sessions_); }

        [[nodiscard]] auto receive(this Server& self, Stamp now, nx_packet_scope const& scope,
            nx_packet_route const* route, Bytes input, Writable plaintext) -> Result<nx_packet_request> {
            if (!valid_peer(scope.peer)) return std::unexpected(Error::invalid_peer);
            if (input.size() > max_body || input.size() < self.keys_.overhead() + header_size)
                return std::unexpected(Error::length);
            OpenPacket opened;
            Slot slot;
            if (self.keys_.chacha) {
                if (route) return std::unexpected(Error::binding);
                auto status = opened.open_chacha(self.crypto_, self.keys_.chacha, input, plaintext);
                if (!status) return std::unexpected(status.error());
                slot = self.sessions_.find(opened.id());
            } else {
                if (route) {
                    if (input.size() < aes_overhead + 16 + header_size ||
                        !self.crypto_.equal({route->scratch + 16, 16}, self.identity_))
                        return std::unexpected(Error::binding);
                    std::memcpy(opened.header.data(), route->scratch, 16);
                    input = input.subspan(32);
                } else {
                    auto header = self.crypto_.transform(self.keys_.decrypt, input.first<16>(), opened.header);
                    if (!header) return std::unexpected(header.error());
                    input = input.subspan(16);
                }
                slot = self.sessions_.find(opened.id());
                auto const* cached = slot != no_slot ? &self.sessions_.at(slot).rx : nullptr;
                auto status = opened.open_aes(self.crypto_, self.key_.get(), cached, input, plaintext);
                if (!status) return std::unexpected(status.error());
            }
            auto packet = read_packet(opened.header, opened.body, now.wall, {});
            if (!packet) return std::unexpected(packet.error());
            nx_destination destination{};
            auto address = parse_destination(packet->address, false, destination);
            if (!address) return std::unexpected(address.error());
            destination.network = NX_UDP;
            auto accepted = self.sessions_.accept(slot, now, scope, *packet, std::move(opened.candidate));
            if (!accepted) return std::unexpected(accepted.error());
            auto const& session = self.sessions_.at(*accepted);
            return nx_packet_request{session.client, session.generation, *accepted, slot == no_slot,
                                     destination, view(packet->payload)};
        }

        [[nodiscard]] auto reply(this Server& self, Stamp now, Id listener, Id flow,
            nx_packet_peer const& source, Bytes payload, Writable out, nx_packet_reply& reply) -> Result<std::size_t> {
            auto slot = self.sessions_.find(flow);
            if (slot == no_slot) return std::unexpected(Error::missing);
            auto& session = self.sessions_.at(slot);
            if (session.retired || session.listener != listener) return std::unexpected(Error::missing);

            constexpr Block zeros{};
            if (!valid_peer(source) || !std::memcmp(source.address, zeros.data(), zeros.size()))
                return std::unexpected(Error::invalid_peer);
            auto size = source.family == 4 ? 4u : 16u;
            auto limit = session.peer.family == 4 ? 65507u : 65527u;
            auto overhead = self.keys_.overhead() + header_size + 8 + size + 3;
            if (payload.size() > limit - overhead) return std::unexpected(Error::oversize);
            if (out.size() < overhead + payload.size()) return std::unexpected(Error::state);

            // Reserve only after all endpoint and size checks. Once charged,
            // a number is never reused, even when encryption fails.
            auto number = self.sessions_.reserve_reply(self.crypto_, slot, now);
            if (!number) return std::unexpected(number.error());
            if (!session.server) return std::unexpected(Error::state);
            if (!self.keys_.chacha && !session.tx) {
                std::array<Byte, 8> salt;
                write_be(salt.data(), *session.server);
                session.tx = self.crypto_.session(self.key_.get(), salt);
                if (!session.tx) return std::unexpected(Error::backend);
            }
            // A reply always has a numeric source. Serialize it once in the
            // prefix instead of constructing and reparsing a SOCKS address.
            constexpr auto address_offset = 16 + header_size + 8;
            std::array<Byte, address_offset + 19> storage;
            auto prefix = Writable{storage}.first(address_offset + size + 3);
            write_packet_header(prefix.first<16>(), prefix.subspan(16), *session.server, *number, now.wall,
                                session.client, 0);
            auto address = prefix.subspan<address_offset>();
            address[0] = source.family == 4 ? 1 : 4;
            std::memcpy(address.data() + 1, source.address, size);
            write_be(address.data() + 1 + size, source.port);
            auto total = overhead + payload.size();
            auto written = self.keys_.seal_packet(self.crypto_, session.tx, prefix, payload, out.first(total));
            if (!written) return std::unexpected(written.error());
            self.sessions_.touch(slot, now.mono);
            reply = {session.peer, session.generation};
            return total;
        }
    };
}
