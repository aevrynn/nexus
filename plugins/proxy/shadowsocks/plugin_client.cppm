module;
#include <nexus/protocol_keyed.h>
export module plugin.shadowsocks.client;
import std;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.packets;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.replay;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    class Client {
        struct Receiver {
            Id server = 0;
            Aead rx;
        };
        struct Family {
            Id id = 0;
            ClientHistory history;
            Aead tx;
            // A server replacement can leave replies in flight on both
            // sessions. Keep just two keys, independent of the replay limit.
            Receiver current, previous;
        };

        Profile const& profile_;
        PacketKeys keys_;
        // Each destination family gets its own ID even on a shared socket.
        // The authenticated echoed client ID selects the receive window.
        std::array<std::optional<Family>, 2> families_;

        [[nodiscard]] auto family(this Client& self, bool ipv6) -> Result<Family*> {
            auto& selected = self.families_[ipv6];
            if (selected) return &*selected;
            auto crypto = self.profile_.crypto;
            auto id = crypto.unique_id();
            if (!id) return std::unexpected(id.error());
            Aead tx;
            if (!self.keys_.chacha) {
                std::array<Byte, 8> salt;
                write_be(salt.data(), *id);
                tx = crypto.session(self.profile_.key.get(), salt);
                if (!tx) return std::unexpected(Error::backend);
            }
            auto& created = selected.emplace();
            created.id = *id;
            created.tx = std::move(tx);
            return &created;
        }

        [[nodiscard]] auto decrypt(this Client& self, Writable input, OpenPacket& packet) -> Result<void> {
            auto crypto = self.profile_.crypto;
            if (self.keys_.chacha) {
                if (input.size() < chacha_overhead + header_size + 8) return std::unexpected(Error::length);
                return packet.open_chacha(crypto, self.keys_.chacha, input, input.subspan(24));
            }
            if (input.size() < aes_overhead + header_size + 8) return std::unexpected(Error::length);
            auto status = crypto.transform(self.keys_.decrypt, input.first<16>(), packet.header);
            if (!status) return status;
            auto body = input.subspan(16);
            auto server = packet.id();
            Aead const* cached = nullptr;
            for (auto const& item : self.families_) {
                if (!item) continue;
                auto const& family = *item;
                if (family.current.server == server && family.current.rx) {
                    cached = &family.current.rx;
                    break;
                }
                if (family.previous.server == server && family.previous.rx) {
                    cached = &family.previous.rx;
                    break;
                }
            }
            return packet.open_aes(crypto, self.profile_.key.get(), cached, body, body);
        }

    public:
        Client(Profile const& profile, PacketKeys keys) : profile_(profile), keys_(std::move(keys)) {}

        [[nodiscard]] auto encode(this Client& self, Bytes input, Writable wire) -> Result<std::size_t> {
            auto size = address_size(input);
            if (!size || input.size() < size + 2 || !port(input.first(size)) ||
                read_be<std::uint16_t>(input.data() + size) != input.size() - size - 2)
                return std::unexpected(Error::address);
            auto selected = self.family(input.front() == 4);
            if (!selected) return std::unexpected(selected.error());
            auto& family = **selected;
            auto now = self.profile_.crypto.sample();
            if (!now) return std::unexpected(now.error());
            auto number = family.history.next(*now);
            if (!number) return std::unexpected(number.error());
            Packet packet{family.id, *number, now->wall, input.first(size), input.subspan(size + 2)};
            return self.keys_.encode(self.profile_.crypto, family.tx, packet, {}, wire);
        }

        [[nodiscard]] auto decode(this Client& self, Writable wire) -> Result<Bytes> {
            auto now = self.profile_.crypto.sample();
            if (!now) return std::unexpected(now.error());
            bool active = false;
            for (auto& item : self.families_) {
                if (!item) continue;
                auto status = item->history.advance(*now);
                if (!status) return std::unexpected(status.error());
                active = true;
            }
            if (!active) return std::unexpected(Error::missing);
            OpenPacket packet;
            auto decrypted = self.decrypt(wire, packet);
            if (!decrypted) return std::unexpected(decrypted.error());
            auto client = read_be<Id>(packet.body.data() + 9);
            auto it = std::ranges::find_if(self.families_, [client](auto const& item) {
                return item && item->id == client;
            });
            if (it == self.families_.end()) return std::unexpected(Error::missing);
            auto& family = **it;
            auto fields = read_packet(packet.header, packet.body, now->wall, client);
            if (!fields) return std::unexpected(fields.error());
            auto accepted = family.history.accept(fields->session, fields->number);
            if (!accepted) return std::unexpected(accepted.error());
            if (packet.candidate) {
                family.previous = std::move(family.current);
                family.current = {fields->session, std::move(packet.candidate)};
            }
            if (!port(fields->address)) return std::unexpected(Error::address);

            // Move just the address into two consumed prefix bytes. A zero
            // length payload is an ordinary datagram with a zero length word.
            auto size = fields->address.size();
            auto offset = static_cast<std::size_t>(fields->address.data() - wire.data()) - 2;
            auto output = wire.subspan(offset, size + 2 + fields->payload.size());
            std::memmove(output.data(), fields->address.data(), size);
            write_be(output.data() + size, static_cast<std::uint16_t>(fields->payload.size()));
            return output;
        }
    };

    [[nodiscard]] inline auto open_packets(void const* configuration) noexcept -> void* try {
        auto* profile = static_cast<Profile const*>(configuration);
        if (!profile || profile->inbound || profile->mode != NX_PACKET_NATIVE) return nullptr;
        auto keys = PacketKeys::create(*profile);
        if (!keys) return nullptr;
        return new Client(*profile, std::move(*keys));
    } catch (...) { return nullptr; }

    inline auto destroy_packets(void* state) noexcept -> void { delete static_cast<Client*>(state); }

    [[nodiscard]] inline auto encode_packet(void* state, Byte const* input, std::size_t length,
                                           nx_buffer* out) noexcept -> int try {
        auto* wire = nx_buffer_data(out);
        if (!state || !input || length > max_body || !wire) return -1;
        auto size = static_cast<Client*>(state)->encode({input, length}, {wire, out->capacity - out->offset});
        if (!size) return -1;
        out->length = *size;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto decode_packet(void* state, nx_buffer* wire) noexcept -> int try {
        auto* input = nx_buffer_data(wire);
        if (!state || !input || wire->length > max_body) return -1;
        auto frame = static_cast<Client*>(state)->decode({input, wire->length});
        if (!frame) {
            switch (frame.error()) {
            case Error::conflict:
            case Error::reversed:
            case Error::full:
            case Error::backend:
                return -1;
            default:
                return NX_PACKET_DROP;
            }
        }
        wire->offset = static_cast<std::size_t>(frame->data() - wire->base);
        wire->length = frame->size();
        return NX_READY;
    } catch (...) { return -1; }

    inline constexpr nx_packet_filter_v1 packets{
        NX_PACKET_FILTER_ABI, sizeof(nx_packet_filter_v1), NX_SOCKS_ADDRESS,
        aes_overhead + max_identities * 16 + header_size - 2,
        open_packets, destroy_packets, encode_packet, decode_packet
    };
}
