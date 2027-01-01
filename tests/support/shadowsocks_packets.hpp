#pragma once
#include "shadowsocks_udp.hpp"

namespace ss_test {
    using Sessions = net::udp_flow::UdpServerSessions;
    inline auto profile(View key, std::string_view method, std::uint32_t role, View identity = {})
        -> std::unique_ptr<ss2022::Profile> {
        std::array keys{ss2022::view(key), ss2022::view(identity)};
        auto crypto = ss2022::Crypto::resolve(*relay::plugin::key_services(), method).value();
        return ss2022::Profile::create(crypto, role, NX_PACKET_NATIVE,
            std::span{keys}.first(identity.empty() ? 1 : 2)).value();
    }

    inline auto sessions(View key, std::size_t capacity, std::string_view method = aes128)
        -> std::shared_ptr<Sessions> {
        auto config = profile(key, method, NX_INBOUND);
        auto owner = Sessions::create(&ss2022::packet_listener, config.get(), capacity, method);
        if (!owner) throw std::runtime_error("cannot create SS packet listener");
        return owner;
    }

    struct PacketCodec {
        std::unique_ptr<ss2022::Profile> config;
        ss2022::PacketKeys keys;
        PacketCodec(View key, std::string_view method = aes128, View identity = {})
            : config(profile(key, method, NX_OUTBOUND, identity)), keys(ss2022::PacketKeys::create(*config).value()) {}

        [[nodiscard]] auto encode_into(ss2022::Packet packet, std::optional<std::uint64_t> client,
                                       std::span<std::uint8_t> out) const -> Result<std::size_t> {
            ss2022::Aead cipher;
            if (!keys.chacha) {
                Id salt;
                ss2022::write_be(salt.data(), packet.session);
                cipher = config->crypto.session(config->key.get(), salt);
                if (!cipher) return std::unexpected(Error::backend);
            }
            return keys.encode(config->crypto, cipher, packet, client, out);
        }

        [[nodiscard]] auto encode(ss2022::Packet packet, std::optional<std::uint64_t> client = {}) const
            -> Result<Bytes> {
            Bytes wire(ss2022::header_size + keys.overhead() + (client ? 8 : 0) +
                       packet.address.size() + packet.payload.size());
            auto n = encode_into(packet, client, wire);
            if (!n) return std::unexpected(n.error());
            if (*n != wire.size()) return std::unexpected(Error::length);
            return wire;
        }

        [[nodiscard]] auto open(View wire, std::span<std::uint8_t> scratch) const -> Result<ss2022::OpenPacket> {
            ss2022::OpenPacket opened;
            auto crypto = config->crypto;
            if (keys.chacha) {
                if (auto rc = opened.open_chacha(crypto, keys.chacha, wire, scratch); !rc)
                    return std::unexpected(rc.error());
            } else {
                if (wire.size() < keys.overhead()) return std::unexpected(Error::length);
                auto const& decrypt = keys.decrypt;
                if (auto rc = crypto.transform(decrypt, wire.first<16>(), opened.header); !rc)
                    return std::unexpected(rc.error());
                if (auto rc = opened.open_aes(crypto, config->key.get(), nullptr, wire.subspan(16), scratch); !rc)
                    return std::unexpected(rc.error());
            }
            return opened;
        }

        [[nodiscard]] auto read(View wire, std::span<std::uint8_t> scratch, std::uint64_t wall,
                                std::optional<std::uint64_t> client = {}) const -> Result<ss2022::Packet> {
            auto decoded = open(wire, scratch);
            if (!decoded) return std::unexpected(decoded.error());
            return ss2022::read_packet(decoded->header, decoded->body, wall, client);
        }
    };
}
