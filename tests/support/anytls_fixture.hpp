#pragma once

// Shared SDK client. Each owner is destroyed by the exact table that
// allocated it. Only the host's digest operation sees the test passwords.
namespace anytls_test {
    using Byte = std::uint8_t;
    using Wire = std::vector<Byte>;
    using Owner = std::unique_ptr<void, void (*)(void*)>;
    using Id = std::uint64_t;

    inline auto require(bool ok, std::source_location where = std::source_location::current()) -> void {
        if (ok) return;
        std::println(std::cerr, "AnyTLS failure at {}:{}", where.file_name(), where.line());
        std::exit(1);
    }

    inline auto descriptor() -> nx_protocol_v4 const& {
        static auto loaded = relay::module_descriptor("anytls", NX_OUTBOUND);
        if (!loaded) {
            std::println(std::cerr, "AnyTLS load failed: {}", loaded.error());
            std::exit(1);
        }
        require(nx_protocol_valid(*loaded) && (*loaded)->release);
        return **loaded;
    }

    inline auto api() -> nx_multiplex_v1 const& {
        static auto* table = nx_protocol_multiplex(&descriptor());
        require(nx_multiplex_valid(table, NX_OUTBOUND) && nx_multiplex_valid(table, NX_INBOUND));
        return *table;
    }

    struct Credentials {
        std::span<std::string_view const> passwords;

        static auto digest(void const* source, std::size_t index, std::uint32_t algorithm,
                           Byte* output, std::size_t length) noexcept -> int {
            auto const& values = static_cast<Credentials const*>(source)->passwords;
            if (algorithm != NX_SHA256 || index >= values.size() || length != 32) return -1;
            auto password = values[index];
            if (password.empty() || password.size() > 4096) return -1;
            nx_key_view bytes{reinterpret_cast<Byte const*>(password.data()), password.size()};
            return relay::plugin::host_services()->keys->digest(algorithm, bytes, {}, output, length);
        }
        nx_passwords_v1 source{NX_PASSWORDS_ABI, sizeof(nx_passwords_v1), this, passwords.size(), digest};
    };

    inline auto configure(nx_host_v1 const& host, std::uint32_t role, std::span<std::string_view const> passwords,
                          nx_multiplex_policy& limits, nx_options_v1 options = {.version = NX_OPTIONS_ABI,
                                                                              .size = sizeof(nx_options_v1)})
        -> Owner {
        Credentials credentials{passwords};
        options.passwords = &credentials.source;
        return {api().prepare(&host, role, &options, &limits), descriptor().release};
    }

    inline constexpr nx_destination target{.network = NX_TCP, .family = 4, .length = 4,
                                           .host = {127, 0, 0, 1}, .port = 443};

    struct Endpoint {
        nx_host_v1 const& host;
        nx_multiplex_v1 const& mux;
        nx_multiplex_policy limits{};
        Owner config, worker, session;

        explicit Endpoint(std::uint32_t role, std::initializer_list<std::string_view> users = {"password"},
                          nx_host_v1 const& services = *relay::plugin::host_services())
            : host(services), mux(api()), config(configure(host, role, users, limits)),
              worker(nullptr, mux.destroy_worker), session(nullptr, mux.destroy) {
            require(config && nx_multiplex_policy_valid(&limits));
            worker.reset(mux.worker(config.get()));
            require(worker != nullptr);
            restart();
        }

        auto restart(this Endpoint& self) -> void {
            self.session.reset(self.mux.create(self.worker.get()));
            require(self.session != nullptr);
        }
        auto get(this Endpoint const& self) noexcept -> void* { return self.session.get(); }
        auto poll(this Endpoint const& self) -> nx_multiplex_state {
            nx_multiplex_state state{};
            require(self.mux.poll(self.get(), self.host.monotonic_ms(), &state) == NX_READY);
            require(!state.length || state.wire);
            return state;
        }
        auto take(this Endpoint& self) -> Wire {
            auto state = self.poll();
            require(state.length != 0);
            Wire wire(state.wire, state.wire + state.length);
            require(self.mux.commit(self.get()) == NX_READY);
            return wire;
        }
        auto drain(this Endpoint& self) -> Wire {
            Wire wire;
            while (self.poll().length) {
                auto part = self.take();
                wire.insert(wire.end(), part.begin(), part.end());
            }
            return wire;
        }
        auto receive(this Endpoint& self, std::span<Byte> wire) -> void {
            while (!wire.empty()) {
                std::size_t used = 0;
                auto rc = self.mux.feed(self.get(), wire.data(), wire.size(), &used);
                require((rc == NX_READY && used == wire.size()) || (rc == NX_MORE && used && used <= wire.size()));
                wire = wire.subspan(used);
            }
        }
        auto open(this Endpoint& self, nx_destination const& d = target, Id deadline = UINT64_MAX) -> Id {
            Id id = 0, ticket = 0;
            require(self.mux.open(self.get(), &d, deadline, &id, &ticket) == NX_READY);
            require(id && ticket > self.poll().committed);
            return id;
        }
        auto write(this Endpoint& self, Id id, std::span<Byte const> data) -> Id {
            std::size_t used = 0;
            Id ticket = 0;
            require(self.mux.write(self.get(), id, data.data(), data.size(), &used, &ticket) == NX_READY);
            require(used == data.size() && ticket > self.poll().committed);
            return ticket;
        }
        auto finish(this Endpoint& self, Id id) -> Id {
            Id ticket = 0;
            require(self.mux.finish(self.get(), id, &ticket) == NX_READY);
            return ticket;
        }
        auto release(this Endpoint& self, Id id) -> void { self.mux.release(self.get(), id); }
    };

    inline auto frame(std::uint8_t command, std::uint32_t id, std::span<Byte const> input = {}) -> Wire {
        require(input.size() <= UINT16_MAX);
        Wire result{command, Byte(id >> 24), Byte(id >> 16), Byte(id >> 8), Byte(id),
                    Byte(input.size() >> 8), Byte(input.size())};
        result.insert(result.end(), input.begin(), input.end());
        return result;
    }
    inline auto frame(std::uint8_t command, std::uint32_t id, std::string_view payload) -> Wire {
        return frame(command, id, std::span(reinterpret_cast<Byte const*>(payload.data()), payload.size()));
    }
}
