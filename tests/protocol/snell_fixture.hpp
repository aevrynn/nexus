#pragma once
#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_pool.h"

namespace snell_test {
    using Byte = std::uint8_t;
    using Bytes = std::vector<Byte>;
    using View = std::span<Byte const>;
    using Owned = std::unique_ptr<void, void (*)(void*)>;

    inline auto check(bool ok, std::string_view message, std::source_location where = std::source_location::current()) -> void {
        if (ok) return;
        std::println(std::cerr, "{}:{}: {}", where.file_name(), where.line(), message);
        std::exit(1);
    }
    inline auto bytes(std::string_view s) -> Bytes { return Bytes(s.begin(), s.end()); }
    inline auto sequence(std::size_t n) -> Bytes {
        Bytes data(n);
        for (std::size_t i = 0; i < n; ++i) data[i] = static_cast<Byte>(i * 37u + 11u);
        return data;
    }
    inline auto from_hex(std::string_view hex) -> Bytes {
        check(hex.size() % 2 == 0, "odd hex length");
        Bytes result;
        result.reserve(hex.size() / 2);
        while (!hex.empty()) {
            Byte value;
            auto [end, ec] = std::from_chars(hex.data(), hex.data() + 2, value, 16);
            check(ec == std::errc{} && end == hex.data() + 2, "hexadecimal vector");
            result.push_back(value);
            hex.remove_prefix(2);
        }
        return result;
    }
    inline auto target(std::string_view host = "example.com", std::uint16_t port = 443) -> nx_destination {
        check(!host.empty() && host.size() <= 255, "test domain");
        nx_destination result{.network = NX_TCP, .length = static_cast<Byte>(host.size()), .port = port};
        std::ranges::copy(host, result.host);
        return result;
    }
    inline auto packet(Byte family, View address, std::uint16_t port, View payload) -> Bytes {
        nx_uot_view view{address.data(), payload.data(), address.size(), payload.size(), port, family};
        Bytes result(nx_uot_size(&view));
        check(!result.empty() && nx_uot_write(&view, result.data(), result.size()) == result.size(), "build datagram");
        return result;
    }
    inline auto descriptor() -> nx_protocol_v4 const& {
        static auto* api = [] {
            auto result = relay::module_descriptor("snell", NX_OUTBOUND | NX_INBOUND);
            if (!result) check(false, result.error());
            auto* table = *result;
            check(nx_protocol_valid(table) && nx_keyed_valid(nx_protocol_keyed(table)) &&
                  nx_stream_pool_valid(nx_protocol_stream_pool(table)) &&
                  nx_protocol_resource(table, NX_RESOURCE_LISTENERS) &&
                  nx_transport_valid(table->transport, NX_INBOUND) && nx_transport_valid(table->transport, NX_OUTBOUND),
                  "complete Snell plugin descriptor");
            return table;
        }();
        return *api;
    }
    inline auto resources() -> Owned {
        auto* table = nx_protocol_resource(&descriptor(), NX_RESOURCE_LISTENERS);
        auto result = Owned(table->create(), table->destroy);
        check(bool(result), "allocate listener group");
        return result;
    }

    // Exercise the same structured configuration and private-file callbacks
    // as the host. A configuration must retain no pointers into this fixture.
    struct Credentials {
        std::string psk = "snell-v6-public-test-key";
        std::string user;
        std::vector<std::pair<std::string, std::string>> users;
        std::string field;
        std::uint32_t reason = 0;

        auto prepare(this Credentials& self, bool server, std::string_view mode,
                     void* shared = nullptr, bool reuse = false, std::uint32_t capacity = 262144,
                     std::uint32_t seconds = 60, std::string_view extra = {},
                     nx_key_services_v1 const* services = relay::plugin::key_services()) -> Owned {
            self.field.clear();
            self.reason = 0;
            auto text = [](std::string_view value) -> nx_option_text { return {value.data(), value.size()}; };
            auto number = [](std::uint64_t value) -> nx_option_value {
                return {.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = value};
            };
            auto string = [&](std::string_view value, std::size_t index = NX_OPTION_NO_FILE) -> nx_option_value {
                return {.kind = NX_OPTION_STRING, .file = index, .text = text(value)};
            };
            std::vector<nx_option_node> nodes;
            std::deque<nx_option_value> args;
            auto scalar = [&](std::string_view name, nx_option_value value) {
                nodes.push_back({.name = text(name), .arguments = &args.emplace_back(value), .argument_count = 1});
            };
            bool legacy = mode == "none" || mode == "http" || mode == "tls";
            scalar("version", number(legacy ? (server ? 5 : 4) : 6));
            scalar("psk-file", string("/psk", 0));
            if (!self.user.empty()) scalar("user-file", string("/user", 1));
            scalar(legacy ? "obfs-mode" : "mode", string(mode));
            if (!extra.empty()) scalar(extra, string("unused"));
            if (server) {
                scalar("replay-window-seconds", number(seconds));
                scalar("replay-cache-capacity", number(capacity));
            } else {
                scalar("reuse", {.kind = NX_OPTION_BOOL, .file = NX_OPTION_NO_FILE, .boolean = reuse});
                if (mode == "http" || mode == "tls") scalar("obfs-host", string("cdn.example.net"));
                if (mode == "http") scalar("obfs-uri", string("/test"));
            }
            std::vector<nx_option_node> users;
            std::vector<nx_option_property> paths;
            paths.reserve(self.users.size());
            for (auto const& [name, _] : self.users) {
                auto& prop = paths.emplace_back(text("user-file"), string("/user", 2 + users.size()));
                users.push_back({.name = text("user"), .arguments = &args.emplace_back(string(name)), .argument_count = 1,
                                 .properties = &prop, .property_count = 1});
            }
            if (!users.empty()) nodes.push_back({.name = text("users"), .children = users.data(), .child_count = users.size()});

            nx_passwords_v1 files{NX_PASSWORDS_ABI, sizeof(nx_passwords_v1), &self, 2 + users.size(),
                [](void const*, std::size_t, std::uint32_t, Byte*, std::size_t) { return -1; }};
            nx_options_v1 options{
                .version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1), .nodes = nodes.data(), .count = nodes.size(),
                .passwords = &files, .context = &self,
                .read_file = [](void* p, std::size_t i, nx_option_text* out) {
                    auto& c = *static_cast<Credentials*>(p);
                    if (i >= 2 + c.users.size()) return -1;
                    auto& value = i == 0 ? c.psk : i == 1 ? c.user : c.users[i - 2].second;
                    *out = {value.data(), value.size()};
                    return 0;
                },
                .invalid_field = [](void* p, nx_option_text name, std::uint32_t reason) {
                    auto& c = *static_cast<Credentials*>(p);
                    c.field.assign(name.data, name.size);
                    c.reason = reason;
                }
            };
            auto const& api = descriptor();
            auto* result = nx_protocol_keyed(&api)->configure(services, server ? NX_INBOUND : NX_OUTBOUND,
                                                              NX_PACKET_STREAM, &options, shared, nullptr, 0);
            return Owned(result, api.release);
        }
    };

    struct Peer {
        nx_protocol_v4 const& api = descriptor();
        nx_stream_pool_v1 const& pool = *nx_protocol_stream_pool(&api);
        nx_stream_cache_policy policy;
        nx_destination destination;
        Owned state;
        Bytes scratch;
        std::size_t count = 0;

        static auto configuration(Owned const& cfg) -> void const* {
            check(bool(cfg), "prepare plugin configuration");
            return cfg.get();
        }
        explicit Peer(Owned const& config, nx_destination dst = {})
            : policy(pool.policy(configuration(config))), destination(dst),
              state(api.transport->open(config.get(), dst.network ? NX_OUTBOUND : NX_INBOUND,
                                        dst.network ? &destination : nullptr, UINT64_MAX), api.transport->destroy),
              scratch(api.handshake_capacity) {
            check(bool(state), "open plugin stream");
        }
        auto step(this Peer& self, std::size_t received = 0) -> int {
            self.count = 0;
            return self.api.handshake(self.state.get(), &self.destination, self.scratch.data(), self.scratch.size(),
                                      received, &self.count);
        }
        auto data(this Peer const& self) -> Bytes {
            check(self.count <= self.scratch.size(), "handshake output bounds");
            return {self.scratch.data(), self.scratch.data() + self.count};
        }
        auto start(this Peer& self) -> Bytes {
            check(self.step() == NX_WRITE && self.count, "outbound greeting");
            return self.data();
        }
        auto consume(this Peer& self, View& wire, std::size_t fragment = 37) -> int {
            int status = self.step();
            std::size_t received = 0;
            while (status == NX_READ || status == NX_READ_PREFIX) {
                if (status == NX_READ) received = 0;
                check(self.count > received && self.count <= std::max(self.api.handshake_capacity, self.api.handshake_limit),
                      "handshake input bounds");
                if (self.count > self.scratch.size()) self.scratch.resize(self.count);
                auto n = self.count - received;
                if (status == NX_READ_PREFIX) n = std::min({n, wire.size(), fragment});
                if (!n || wire.size() < n) return status;
                std::copy_n(wire.data(), n, self.scratch.data() + received);
                wire = wire.subspan(n);
                received += n;
                status = self.step(received);
            }
            return status;
        }
        auto principal(this Peer const& self) -> std::string_view {
            std::size_t n = 0;
            auto name = self.api.principal(self.state.get(), &n);
            return n ? std::string_view(name, n) : std::string_view{};
        }
        auto reply(this Peer& self, Byte error = 0) -> Bytes {
            Bytes out(self.api.result_capacity);
            std::size_t n = 0;
            auto rc = error ? self.pool.failure(self.state.get(), error, out.data(), out.size(), &n)
                            : self.api.result(self.state.get(), 1, out.data(), out.size(), &n);
            check(rc == NX_READY && n && n <= out.size(), "listener reply");
            out.resize(n);
            return out;
        }
        auto encode(this Peer& self, View data, bool final = false) -> Bytes {
            Bytes wire, tmp(self.policy.write_capacity);
            for (;;) {
                nx_io io{data.data(), data.size(), 0, tmp.data(), tmp.size(), 0};
                auto rc = self.api.encode(self.state.get(), &io, final);
                check(io.consumed <= data.size() && io.produced <= tmp.size(), "encode bounds");
                data = data.subspan(io.consumed);
                wire.insert(wire.end(), tmp.data(), tmp.data() + io.produced);
                if (rc == NX_READY) {
                    check(data.empty(), "encoder consumed all input");
                    return wire;
                }
                check(rc == NX_MORE && (io.consumed || io.produced), "encoder progress");
            }
        }
        auto decode(this Peer& self, View wire, Bytes& data, std::size_t fragment = 251, std::size_t output = 509) -> int {
            Bytes buffer(output);
            auto status = NX_READY;
            do {
                auto input = wire.first(std::min(fragment, wire.size()));
                wire = wire.subspan(input.size());
                do {
                    nx_io io{input.data(), input.size(), 0, buffer.data(), buffer.size(), 0};
                    status = self.api.decode(self.state.get(), &io, false);
                    if (status < 0) return status;
                    check(io.consumed <= input.size() && io.produced <= output, "decode bounds");
                    input = input.subspan(io.consumed);
                    data.insert(data.end(), buffer.data(), buffer.data() + io.produced);
                    check(status == NX_MORE ? io.consumed || io.produced : input.empty(), "decoder progress");
                } while (status == NX_MORE);
                if (status == NX_STREAM_EOF) {
                    check(wire.empty(), "unread bytes after logical EOF");
                    return status;
                }
                check(status == NX_READY, "decoder status");
            } while (!wire.empty());
            return status;
        }
        auto park(this Peer& self) -> bool { return self.pool.park(self.state.get()) == 1; }
    };
}
