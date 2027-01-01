#pragma once

namespace ssh_test {
    inline auto services() -> ssh::Services const& { return *relay::plugin::host_services()->keys; }

    inline auto sha256(ssh::Bytes input) -> ssh::Fingerprint {
        ssh::Fingerprint result;
        if (!ssh::sha256(services(), input, result)) throw std::runtime_error("SSH digest failed");
        return result;
    }

    inline auto ed25519_pem(std::uint8_t seed_byte) -> std::string {
        // Test-only Ed25519 keys from public RFC 8032 test vectors.
        static constexpr std::array<std::uint8_t, 32> tv1_seed{
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
            0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
        };
        static constexpr std::array<std::uint8_t, 32> tv1_pub{
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
            0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
        };
        static constexpr std::array<std::uint8_t, 32> tv2_seed{
            0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
            0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb
        };
        static constexpr std::array<std::uint8_t, 32> tv2_pub{
            0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
            0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c
        };
        auto const& seed = seed_byte == 1 ? tv1_seed : tv2_seed;
        auto const& pub = seed_byte == 1 ? tv1_pub : tv2_pub;
        std::array<std::uint8_t, 64> sk64{};
        std::ranges::copy(seed, sk64.begin());
        std::ranges::copy(pub, sk64.begin() + 32);
        ssh::Writer pub_w, priv_w, root;
        pub_w.string("ssh-ed25519").string(pub);
        priv_w.u32(0x11223344u).u32(0x11223344u).string("ssh-ed25519").string(pub).string(sk64).string("tv");
        std::uint8_t pad = 1;
        while (priv_w.buf.size() % 8 != 0) priv_w.byte(pad++);
        for (char c : std::string_view("openssh-key-v1\0", 15)) root.byte(static_cast<std::uint8_t>(c));
        root.string("none").string("none").string("").u32(1).string(pub_w.buf).string(priv_w.buf);
        auto pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + encoding::encode_base64(root.buf) + "\n-----END OPENSSH PRIVATE KEY-----\n";
        return pem;
    }

    inline auto key_from_vector(std::uint8_t number) -> ssh::PrivateKey {
        auto key = ssh::PrivateKey::parse(services(), ed25519_pem(number));
        if (!key) throw std::runtime_error(key.error());
        return std::move(*key);
    }

    inline auto direction(ssh::CipherKind cipher, ssh::Bytes secret, ssh::Bytes hash, ssh::Bytes session,
                          bool client) -> ssh::DirectionKeys {
        // Independent RFC 4253 derivation for the scripted peer.
        auto expand = [&](char label, std::span<std::uint8_t> output) {
            ssh::Writer base;
            base.mpint(secret).raw(hash);
            std::size_t used = 0;
            while (used < output.size()) {
                auto message = base;
                if (!used) message.byte(static_cast<std::uint8_t>(label)).raw(session);
                else message.raw(output.first(used));
                auto digest = crypto::digest(crypto::Hash::sha256, message.buf);
                if (!digest || digest->size() != 32) throw std::runtime_error("peer key derivation failed");
                auto count = std::min(digest->size(), output.size() - used);
                std::copy_n(digest->data(), count, output.data() + used);
                used += count;
            }
        };
        ssh::DirectionKeys keys;
        keys.cipher = cipher;
        if (cipher != ssh::CipherKind::chacha20_poly1305) expand(client ? 'A' : 'B', keys.iv);
        expand(client ? 'C' : 'D', std::span(keys.key).first(keys.key_bytes()));
        return keys;
    }
}
