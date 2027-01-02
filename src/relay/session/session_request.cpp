module;
#include "../../../include/nexus/protocol_proxy_request.h"
module relay;
import :session_internal;
import capy;
import crypto;
import relay.plugin;
import std;
import utility;

namespace relay::session_detail {
    namespace {
        struct PrincipalAdmission {
            Session& session;
            Credentials const& credentials;

            static auto authenticate(void* context, nx_option_text user, nx_option_text password) noexcept -> int {
                if (!context || !user.data || !password.data || !user.size || !password.size ||
                    user.size > 255 || password.size > 255) return 0;
                auto const& admission = *static_cast<PrincipalAdmission const*>(context);
                auto const& credentials = admission.credentials;
                std::array<std::uint8_t, 255> username{}, secret{};
                utility::scope_exit wipe{[&]() noexcept { crypto::cleanse(secret); crypto::cleanse(username); }};
                std::memcpy(username.data(), user.data, user.size);
                std::memcpy(secret.data(), password.data, password.size);
                auto const user_ok = crypto::constant_time_equal(username, credentials.username) &&
                    user.size == credentials.username_size;
                auto const pass_ok = crypto::constant_time_equal(secret, credentials.password) &&
                    password.size == credentials.password_size;
                return user_ok && pass_ok && admission.session.admit_principal({
                    reinterpret_cast<char const*>(credentials.username.data()), credentials.username_size});
            }
        };
    }

    auto read_proxy_request(plugin::ProxyRequest const& api, HandshakeReader& reader,
                            std::optional<Credentials> const& credentials) -> capy::task<std::optional<nx_destination>> {
        nx_proxy_credentials auth{};
        std::optional<PrincipalAdmission> principal;
        if (credentials) {
            principal.emplace(reader.session, *credentials);
            auth = {&*principal, PrincipalAdmission::authenticate};
        }
        std::uint64_t scratch = 0;
        nx_destination target{};
        plugin::ControlBuffer<544> buffer(api.capacity);
        utility::scope_exit wipe{[&]() noexcept {
            if (!credentials) return;
            crypto::cleanse({buffer.get(), api.capacity});
            auto input = std::span(reader.buf);
            crypto::cleanse(input.first(reader.pos));
            crypto::cleanse(input.subspan(reader.end));
        }};
        std::size_t received = 0;
        for (;;) {
            std::size_t count = 0;
            auto const op = api.step(&scratch, &auth, &target, buffer.get(), api.capacity, received, &count);
            if (op == NX_READY && !count) co_return target;
            if (!count || count > api.capacity) co_return std::nullopt;
            if (op == NX_READ_PREFIX && count > received) {
                if (!co_await reader.read_exact({buffer.get() + received, count - received}))
                    co_return std::nullopt;
                received = count;
                continue;
            }
            if (op != NX_WRITE || !co_await write_all(reader.session.client, {buffer.get(), count}, reader.session))
                co_return std::nullopt;
            reader.nonblock_hint = false;
            received = 0;
        }
    }
}
