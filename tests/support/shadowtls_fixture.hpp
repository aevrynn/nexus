#pragma once

namespace shadowtls_test {
    namespace st = shadowtls;
    inline auto bytes(std::string_view s) noexcept -> st::Input {
        return {reinterpret_cast<st::Byte const*>(s.data()), s.size()};
    }

    inline auto make_client_hello(std::string_view password, std::span<std::uint8_t const, 28> random28,
                           std::string_view sni = {}) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> body;
        body.push_back(1);
        body.push_back(0); body.push_back(0); body.push_back(0); // handshake length filled below
        body.push_back(0x03); body.push_back(0x03);               // TLS 1.2 legacy version
        for (std::uint8_t i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(0x10 + i));
        body.push_back(32);                                       // session_id length = 32
        body.resize(body.size() + 32, 0);
        // cipher_suites (2 bytes + 1 suite) + compression (1 + 1)
        body.insert(body.end(), {0x00, 0x02, 0x13, 0x01, 0x01, 0x00});
        std::vector<std::uint8_t> exts;
        if (!sni.empty()) {
            // Put a dummy grease/supported_versions ext before SNI to test extension walking.
            exts.insert(exts.end(), {0x00, 43, 0x00, 0x03, 0x02, 0x03, 0x04});
            auto const nl = static_cast<std::uint16_t>(sni.size());
            auto const ll = static_cast<std::uint16_t>(3 + nl);
            auto const el = static_cast<std::uint16_t>(2 + ll);
            exts.insert(exts.end(), {0x00, 0x00, static_cast<std::uint8_t>(el >> 8), static_cast<std::uint8_t>(el),
                                     static_cast<std::uint8_t>(ll >> 8), static_cast<std::uint8_t>(ll),
                                     0x00, static_cast<std::uint8_t>(nl >> 8), static_cast<std::uint8_t>(nl)});
            exts.insert(exts.end(), sni.begin(), sni.end());
        }
        body.push_back(static_cast<std::uint8_t>(exts.size() >> 8));
        body.push_back(static_cast<std::uint8_t>(exts.size()));
        body.insert(body.end(), exts.begin(), exts.end());
        std::size_t hs_len = body.size() - 4;
        body[1] = static_cast<std::uint8_t>(hs_len >> 16);
        body[2] = static_cast<std::uint8_t>(hs_len >> 8);
        body[3] = static_cast<std::uint8_t>(hs_len);
        std::ranges::copy(random28, body.begin() + 39);
        std::array<std::uint8_t, 20> digest;
        auto const* services = nx_host_keys(relay::plugin::host_services());
        if (!services || services->hmac(NX_SHA1, st::view(bytes(password)), st::view(body), {},
                                         digest.data(), digest.size()))
            throw std::runtime_error("ClientHello HMAC");
        std::copy_n(digest.data(), 4, body.data() + 67);
        std::vector<std::uint8_t> record{st::handshake, 0x03, 0x01,
                                         static_cast<std::uint8_t>(body.size() >> 8),
                                         static_cast<std::uint8_t>(body.size())};
        record.insert(record.end(), body.begin(), body.end());
        return record;
    }

    inline auto make_server_hello(std::span<std::uint8_t const, 32> server_random, bool tls13, bool include_key_share = true) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> body;
        body.push_back(2);
        body.push_back(0); body.push_back(0); body.push_back(0);
        body.push_back(0x03); body.push_back(0x03);
        body.insert(body.end(), server_random.begin(), server_random.end());
        body.push_back(4);
        body.insert(body.end(), {0xaa, 0xbb, 0xcc, 0xdd});
        body.insert(body.end(), {0x13, 0x01, 0x00}); // TLS_AES_128_GCM_SHA256 + no compression
        if (tls13 && include_key_share) {
            body.insert(body.end(), {0x00, 46, 0x00, 43, 0x00, 0x02, 0x03, 0x04, 0x00, 51, 0x00, 36, 0x00, 0x1d, 0x00, 32});
            body.resize(body.size() + 32, 0x42);
        } else if (tls13) {
            body.insert(body.end(), {0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x04});
        } else {
            body.insert(body.end(), {0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x03});
        }
        std::size_t hs_len = body.size() - 4;
        body[1] = static_cast<std::uint8_t>(hs_len >> 16);
        body[2] = static_cast<std::uint8_t>(hs_len >> 8);
        body[3] = static_cast<std::uint8_t>(hs_len);
        std::vector<std::uint8_t> record{st::handshake, 0x03, 0x03,
                                         static_cast<std::uint8_t>(body.size() >> 8),
                                         static_cast<std::uint8_t>(body.size())};
        record.insert(record.end(), body.begin(), body.end());
        return record;
    }

    inline auto wrap(st::Input body) -> st::Buffer {
        st::Buffer frame(st::header);
        st::record_header(frame, st::handshake, body.size());
        frame.append_range(body);
        return frame;
    }

    inline auto plugin_spec(std::string_view options) -> config::PluginSpec {
        return {.library = "builtin:shadowtls",
                .structured_options = config::PluginSpec::parse_options(options).value()};
    }

    inline auto inbound(std::string_view password_file, std::uint16_t cover, std::uint16_t target)
        -> config::PluginSpec {
        return plugin_spec(std::format(R"(handshake host="127.0.0.1" port={}
target host="127.0.0.1" port={}
authentication {{ user "alice" password-file="{}"; }}
)", cover, target, password_file));
    }

    inline auto outbound(std::string_view password_file) -> config::PluginSpec {
        return plugin_spec(std::format("authentication {{ password-file \"{}\"; }}\n", password_file));
    }
}
