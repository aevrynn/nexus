module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.packets;
import std;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.profile;

export namespace ss2022 {
    struct Hop {
        Aes cipher;
        Block successor;
    };
    struct PacketKeys {
        Aead chacha;
        Aes encrypt, decrypt;
        std::vector<Hop> chain;

        [[nodiscard]] static auto create(Profile const& profile) -> Result<PacketKeys> {
            auto crypto = profile.crypto;
            auto key = profile.key.get();
            PacketKeys result;
            if (crypto.chacha()) {
                result.chacha = crypto.datagram_key(key);
                if (!result.chacha) return std::unexpected(Error::backend);
            } else {
                result.decrypt = crypto.block_key(key, false);
                if (!result.decrypt) return std::unexpected(Error::backend);
                if (profile.chain.empty()) {
                    result.encrypt = crypto.block_key(key, true);
                    if (!result.encrypt) return std::unexpected(Error::backend);
                } else {
                    result.chain.reserve(profile.chain.size());
                    for (auto const& hop : profile.chain) {
                        auto block = crypto.block_key(hop.key.get(), true);
                        if (!block) return std::unexpected(Error::backend);
                        result.chain.push_back({std::move(block), hop.next});
                    }
                }
            }
            return result;
        }

        [[nodiscard]] auto overhead(this PacketKeys const& self) noexcept -> std::size_t {
            return self.chacha ? chacha_overhead : aes_overhead + self.chain.size() * 16;
        }

        // Prefix includes the separate 16-byte header. The payload stays in
        // the original caller buffer up to the single seal_parts operation.
        [[nodiscard]] auto seal_packet(this PacketKeys const& self, Crypto crypto, Aead const& cipher,
                                       Bytes prefix, Bytes payload, Writable wire) -> Result<void> {
            auto header = prefix.first<16>();
            if (self.chacha) {
                auto nonce = wire.first<24>();
                if (auto random = crypto.random(nonce); !random) return std::unexpected(random.error());
                return crypto.seal(self.chacha, nonce, prefix, payload, wire.subspan(24));
            }

            auto const& key = self.chain.empty() ? self.encrypt : self.chain.front().cipher;
            auto status = crypto.transform(key, header, wire.first<16>());
            if (!status) return std::unexpected(status.error());
            auto rest = wire.subspan(16);
            for (auto const& hop : self.chain) {
                Block masked;
                for (std::size_t i = 0; i < masked.size(); ++i) masked[i] = hop.successor[i] ^ header[i];
                auto identity = crypto.transform(hop.cipher, masked, rest.first<16>());
                if (!identity) return std::unexpected(identity.error());
                rest = rest.subspan(16);
            }
            return crypto.seal(cipher, header.subspan<4>(), prefix.subspan(16), payload, rest);
        }

        [[nodiscard]] auto encode(this PacketKeys const& self, Crypto crypto, Aead const& cipher,
                                  Packet const& packet, std::optional<Id> client, Writable output) -> Result<std::size_t> {
            auto fixed = header_size + (client ? 8 : 0);
            auto prefix_size = fixed + packet.address.size();
            auto expansion = prefix_size + self.overhead();
            if (packet.address.size() > max_address || packet.payload.size() > max_body - expansion)
                return std::unexpected(Error::oversize);
            auto total = expansion + packet.payload.size();
            if (output.size() < total) return std::unexpected(Error::length);
            std::array<Byte, 16 + header_size + 8 + max_address> storage;
            auto prefix = Writable{storage}.first(16 + prefix_size);
            auto written = write_packet(prefix.first<16>(), prefix.subspan(16), packet.session, packet.number,
                                        packet.time, client, packet.address, {});
            if (!written) return std::unexpected(written.error());
            auto sealed = self.seal_packet(crypto, cipher, prefix, packet.payload, output.first(total));
            if (!sealed) return std::unexpected(sealed.error());
            return total;
        }
    };

    // An untrusted session identifier may select a cached receive key, but
    // a newly derived key remains local until authentication and admission.
    struct OpenPacket {
        Block header;
        Writable body;
        Aead candidate;

        [[nodiscard]] auto id(this OpenPacket const& self) noexcept -> Id { return read_be<Id>(self.header.data()); }

        [[nodiscard]] auto open_chacha(this OpenPacket& self, Crypto crypto, Aead const& chacha,
                                       Bytes input, Writable output) -> Result<void> {
            if (input.size() < chacha_overhead || output.size() < input.size() - 40)
                return std::unexpected(Error::length);
            auto plain = output.first(input.size() - 40);
            auto opened = crypto.open(chacha, input.first<24>(), input.subspan(24), plain);
            if (!opened) return opened;
            std::memcpy(self.header.data(), plain.data(), self.header.size());
            self.body = plain.subspan(16);
            return {};
        }

        [[nodiscard]] auto open_aes(this OpenPacket& self, Crypto crypto, Bytes key, Aead const* cached,
                                    Bytes encrypted, Writable output) -> Result<void> {
            if (encrypted.size() < tag_size || output.size() < encrypted.size() - tag_size)
                return std::unexpected(Error::length);
            if (!cached || !*cached) {
                self.candidate = crypto.session(key, Bytes{self.header}.first<8>());
                if (!self.candidate) return std::unexpected(Error::backend);
                cached = &self.candidate;
            }
            self.body = output.first(encrypted.size() - tag_size);
            return crypto.open(*cached, Bytes{self.header}.subspan<4>(), encrypted, self.body);
        }
    };

    [[nodiscard]] inline auto packet_route(void const* configuration, nx_key_view wire,
                                           nx_packet_route* out) noexcept -> int try {
        auto* profile = static_cast<Profile const*>(configuration);
        if (!profile || !profile->inbound || !profile->identity_key || !out) return -1;
        if (!wire.data || wire.size < aes_overhead + 16 + header_size || wire.size > max_body)
            return NX_PACKET_RETRY;
        auto crypto = profile->crypto;
        Bytes input(wire.data, wire.size);
        Block header, hash;
        if (!crypto.transform(profile->identity_key, input.first<16>(), header) ||
            !crypto.transform(profile->identity_key, input.subspan<16, 16>(), hash)) return -1;
        for (std::size_t i = 0; i < hash.size(); ++i) hash[i] ^= header[i];
        auto directory = profile->users();
        auto const* user = directory.find(crypto, hash);
        if (!user) return NX_PACKET_RETRY;
        out->token = user->token;
        std::memcpy(out->scratch, header.data(), header.size());
        std::memcpy(out->scratch + header.size(), hash.data(), hash.size());
        return NX_READY;
    } catch (...) { return -1; }
}
