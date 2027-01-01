#pragma once
#include "snell_fixture.hpp"

namespace snell_test {
    // Inject time and salt through the same public callbacks used in
    // production. The cipher, padding profile and nonce progression are real.
    inline thread_local snell::Salt fixed_salt{};
    struct Source {
        nx_host_v1 host;
        nx_key_services_v1 keys;
        snell::Config cfg;

        explicit Source(std::string_view psk, std::string_view mode, bool server = false)
            : host(*relay::plugin::key_services()->host), keys(*relay::plugin::key_services()), cfg(keys, server, true) {
            keys.host = &host;
            keys.wall_seconds = []() -> std::int64_t { return 1700000000; };
            cfg.psk.assign(psk.begin(), psk.end());
            if (mode == "default") {
                std::array<Byte, 32> digest;
                check(keys.blake2b_256(snell::key_view(snell::profile_seed), snell::key_view(cfg.psk), digest.data()) == 0,
                      "derive deterministic profile");
                cfg.format = snell::Format::shaped;
                cfg.shape.emplace(digest);
            } else if (mode == "unshaped") cfg.format = snell::Format::unshaped;
            else if (mode == "unsafe-raw") cfg.format = snell::Format::raw;
            else if (mode == "tls") cfg.obfs = snell::Obfs::tls;
            else if (mode == "http") cfg.obfs = snell::Obfs::http;
            else check(mode == "none", "legacy unwrapped profile");
        }
        auto salt(this Source& self, snell::Salt const& salt) -> void {
            fixed_salt = salt;
            self.host.secure_random = [](Byte* out, std::size_t length) {
                if (length < fixed_salt.size()) return -1;
                std::ranges::copy(fixed_salt, out);
                std::fill(out + fixed_salt.size(), out + length, Byte{0});
                return 0;
            };
        }
    };

    inline auto raw_request(Byte command, std::string_view user = {}, std::string_view name = "example.com",
                            std::uint16_t port = 443, std::string_view early = {}) -> Bytes {
        check(user.size() <= 255 && name.size() <= 255, "wire address and user lengths");
        Bytes data{1, command, static_cast<Byte>(user.size())};
        data.insert(data.end(), user.begin(), user.end());
        if (command == 1 || command == 5) {
            data.push_back(static_cast<Byte>(name.size()));
            data.insert(data.end(), name.begin(), name.end());
            data.push_back(static_cast<Byte>(port >> 8));
            data.push_back(static_cast<Byte>(port));
        }
        data.insert(data.end(), early.begin(), early.end());
        return data;
    }

    inline auto records(snell::Writer& writer, View payload, bool packet = false) -> Bytes {
        Bytes wire;
        Bytes block(67584);
        do {
            auto frame = writer.emit(payload, block, packet, 1700000000);
            check(frame && frame->written && frame->written <= block.size() && frame->consumed <= payload.size() &&
                  (payload.empty() || frame->consumed), "wire frame produced");
            wire.insert(wire.end(), block.data(), block.data() + frame->written);
            payload = payload.subspan(frame->consumed);
        } while (!payload.empty());
        return wire;
    }
    inline auto message(Source const& source, View plain) -> Bytes {
        snell::Writer writer(source.cfg);
        return records(writer, plain);
    }
    inline auto read_record(snell::Reader& reader, View& wire) -> Bytes {
        auto value = reader.next(wire);
        check(value && *value, "decode complete record");
        return Bytes((*value)->begin(), (*value)->end());
    }
}
