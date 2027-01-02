module;
#include <nexus/protocol_keyed.h>
export module plugin.shadowsocks.client;
import std;
import plugin.shadowsocks.channel;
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
            Id id;
            ClientHistory history;
            Aead tx;
            // A server replacement can leave replies in flight on both
            // sessions. Keep just two keys, independent of the replay limit.
            Receiver current, previous;

            Family(Id session, Aead&& key) noexcept : id(session), tx(std::move(key)) {}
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
            return &selected.emplace(*id, std::move(tx));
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

        [[nodiscard]] auto encode(this Client& self, nx_destination const& target, Bytes payload, Writable wire)
            -> Result<std::size_t> {
            std::array<Byte, max_address> storage;
            auto address = packet_address(target, storage);
            if (!address) return std::unexpected(address.error());
            auto selected = self.family(target.family == 6);
            if (!selected) return std::unexpected(selected.error());
            auto& family = **selected;
            auto now = self.profile_.crypto.sample();
            if (!now) return std::unexpected(now.error());
            auto number = family.history.next(*now);
            if (!number) return std::unexpected(number.error());
            Packet packet{family.id, *number, now->wall, *address, payload};
            return self.keys_.encode(self.profile_.crypto, family.tx, packet, {}, wire);
        }

        [[nodiscard]] auto decode(this Client& self, Writable wire, nx_destination& source) -> Result<Bytes> {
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
            auto address = parse_destination(fields->address, false, source);
            if (!address) return std::unexpected(address.error());
            source.network = NX_UDP;
            return fields->payload;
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

    [[nodiscard]] inline auto encode_packet(void* state, nx_destination const* destination, Byte const* payload,
                                           std::size_t length, nx_buffer* out) noexcept -> int try {
        auto* wire = nx_buffer_data(out);
        if (!state || !destination || destination->network != NX_UDP || (length && !payload) || length > max_body || !wire)
            return -1;
        auto size = static_cast<Client*>(state)->encode(*destination, {payload, length}, {wire, out->capacity - out->offset});
        if (!size) return -1;
        out->length = *size;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto decode_packet(void* state, nx_buffer* wire, nx_destination* source) noexcept -> int try {
        auto* input = nx_buffer_data(wire);
        if (!state || !input || !source || wire->length > max_body) return -1;
        auto frame = static_cast<Client*>(state)->decode({input, wire->length}, *source);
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

    inline constexpr nx_packet_filter_v2 packets{
        NX_PACKET_FILTER_ABI, sizeof(nx_packet_filter_v2),
        aes_overhead + max_identities * 16 + header_size + 4,
        open_packets, destroy_packets, encode_packet, decode_packet
    };
}
