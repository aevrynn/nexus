#pragma once
#include "trojan_vectors.hpp"

namespace trojan {
    inline auto hash(std::span<std::uint8_t const> password, std::uint32_t algorithm,
                     std::uint8_t* output, std::size_t size) -> int {
        if (algorithm != NX_SHA224 || size != 28 || password.empty() || password.size() > 4096) return -1;
        auto digest = crypto::digest(crypto::Hash::sha224, password);
        if (!digest || digest->size() != size) return -1;
        std::ranges::copy(*digest, output);
        crypto::cleanse(*digest);
        return 0;
    }

    inline constexpr nx_destination loopback{
        .network = NX_TCP, .family = 4, .length = 4, .host = {127, 0, 0, 1}, .port = 443
    };

    // Observe the authentication prefix from an actual setup exchange.
    class PasswordKey : public crypto::SecretKey<56> {
    public:
        static auto from_password(std::span<std::uint8_t const> password) -> std::expected<PasswordKey, std::string> {
            nx_passwords_v1 source{NX_PASSWORDS_ABI, sizeof(source), &password, 1,
                [](void const* ctx, std::size_t index, std::uint32_t algorithm, std::uint8_t* out, std::size_t size) {
                    return index ? -1 : hash(*static_cast<std::span<std::uint8_t const> const*>(ctx), algorithm, out, size);
                }};
            auto outbound = Outbound::create(&source);
            if (!outbound) return std::unexpected("Trojan setup rejected the password");
            crypto::SecretKey<sizeof(Header)> wire;
            if (outbound->write(loopback, wire.mutable_view()) != 68)
                return std::unexpected("invalid Trojan setup request");
            PasswordKey key;
            std::ranges::copy(wire.view().first<sizeof(Key)>(), key.mutable_view().begin());
            return key;
        }
    };

    struct UserTable {
        Listener listener;
        std::size_t count;

        static auto create(std::span<std::string const> passwords) -> std::expected<UserTable, int> {
            static constexpr nx_host_v1 host{
                .version = NX_HOST_ABI, .size = sizeof(nx_host_v1),
                .secure_random = [](std::uint8_t* data, std::size_t size) { return crypto::random_bytes({data, size}) ? 0 : -1; }
            };
            nx_passwords_v1 source{NX_PASSWORDS_ABI, sizeof(source), &passwords, passwords.size(),
                [](void const* ctx, std::size_t index, std::uint32_t algorithm, std::uint8_t* out, std::size_t size) {
                    auto values = *static_cast<std::span<std::string const> const*>(ctx);
                    if (index >= values.size()) return -1;
                    auto const& value = values[index];
                    return hash({reinterpret_cast<std::uint8_t const*>(value.data()), value.size()}, algorithm, out, size);
                }};
            nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1), .passwords = &source};
            nx_admission_config settings{
                .version = NX_ADMISSION_ABI, .size = sizeof(nx_admission_config), .options = &options,
                .equal = [](std::uint8_t const* a, std::uint8_t const* b, std::size_t n) -> int {
                    return crypto::constant_time_equal({a, n}, {b, n});
                }
            };
            auto listener = Listener::create(host, settings);
            if (!listener) return std::unexpected(listener.error());
            return UserTable{std::move(*listener), passwords.size()};
        }

        auto size(this UserTable const& self) noexcept -> std::size_t { return self.count; }
        auto authenticate(this UserTable const& self, std::span<std::uint8_t const> key)
            -> std::optional<std::size_t> {
            if (key.size() != sizeof(Key)) return {};
            constexpr std::array<std::uint8_t, 12> suffix{13, 10, 1, 1, 127, 0, 0, 1, 1, 187, 13, 10};
            crypto::SecretKey<sizeof(Key) + suffix.size()> wire;
            auto next = std::ranges::copy(key, wire.mutable_view().begin()).out;
            std::ranges::copy(suffix, next);
            std::uint64_t scratch{};
            nx_admission_result result{};
            if (self.listener.step(scratch, wire.view(), wire.view().size(), result) != NX_READY ||
                result.consumed != wire.view().size()) return {};
            return result.principal;
        }
    };
}
