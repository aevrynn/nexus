module;
#include "../../../include/nexus/protocol_tls_auth.h"
module relay:tls_auth_server;
import std;
import config;
import memory.budget;
import relay.tls_auth_binding;
import net.stream_fallback;
import tls.client_hello_stream;
import tls.key_share;
import tls.server_handshake_io;
import rulefile;
import tls.corosio_application;
import tls.corosio_server_handshake;
import platform.wall_clock;
import capy;
import corosio;
import :types;
import :session_interface;
import :internal_decls;
import :server_interface;

namespace relay {
    struct TlsAuthServerProfile {
        tls_auth::Profile auth;
        tls::ServerCredential credential;
        std::string fallback_host;
        std::uint16_t fallback_port;
        std::optional<std::size_t> fallback_resolver;

        static auto load(config::TlsAuthServer const& cfg) -> std::expected<TlsAuthServerProfile, std::string> {
            if (cfg.fallback_host.empty() || !cfg.fallback_port) return std::unexpected("invalid TLS fallback");
            auto auth = tls_auth::Profile::load(cfg, false);
            if (!auth) return std::unexpected(std::move(auth.error()));
            auto credential = [&]() -> std::expected<tls::ServerCredential, std::string> {
                if (cfg.certificate_file.empty() && cfg.signing_key_file.empty()) {
                    auto const& plan = auth->plan();
                    auto generated = plan.certificate_extension_size
                        ? tls::ServerCredential::generate_ed25519_template(plan.certificate_extension_oid,
                            plan.certificate_extension_size)
                        : tls::ServerCredential::generate_ed25519();
                    if (!generated) return std::unexpected("cannot generate TLS credential template");
                    return std::move(*generated);
                }
                auto certificate = rulefile::read_regular_file(cfg.certificate_file);
                if (!certificate || certificate->empty() || certificate->size() > 16384)
                    return std::unexpected("invalid TLS template certificate");
                auto key = rulefile::read_private_file(cfg.signing_key_file);
                if (!key) return std::unexpected("invalid TLS template key");
                auto data = [](std::span<char const> bytes) -> tls_auth::Input {
                    return {reinterpret_cast<std::uint8_t const*>(bytes.data()), bytes.size()};
                };
                auto parsed = tls::ServerCredential::create(data({certificate->data(), certificate->size()}),
                    data(key->bytes()));
                if (!parsed) return std::unexpected("invalid TLS credential template");
                return std::move(*parsed);
            }();
            if (!credential) return std::unexpected(std::move(credential.error()));
            if (credential->scheme() != auth->plan().signature_scheme ||
                auth->table().bind_certificate(auth->config(), tls_auth::view(credential->certificate())) != NX_READY)
                return std::unexpected("TLS authentication rejected the credential template");
            return TlsAuthServerProfile{std::move(*auth), std::move(*credential), cfg.fallback_host, cfg.fallback_port,
                                       cfg.fallback_resolver_index};
        }

        auto handshake(tls_auth::Profile::Session session, std::uint64_t clock, std::uint64_t deadline,
                       std::shared_ptr<memory::Budget> budget, std::string_view protocol) const
            -> std::expected<tls::ServerHandshakeIo, std::string> {
            auto reservation = memory::Budget::reserve(budget, 4 * credential.certificate().size() + 4096);
            if (!reservation) return std::unexpected("TLS credential budget exceeded");
            auto copy = credential.clone();
            if (!copy) return std::unexpected("cannot clone TLS credential");
            (void)reservation->shrink(copy->certificate().size());
            auto handshake = tls::ServerHandshakeIo::create(std::move(*copy), clock, deadline, protocol,
                tls::ServerCredential::max_certificate_list_size, std::move(budget), std::move(reservation));
            if (!handshake || !handshake->enable_authenticated_ed25519())
                return std::unexpected("cannot begin authenticated TLS");

            handshake->set_credential_finalizer([session = std::move(session), &table = auth.table()](
                tls::ServerCredential&& leaf, tls_auth::Input ch, tls_auth::Input sh)
                -> std::expected<tls::ServerCredential, tls::ServerHandshakeIoError> {
                if (!leaf.update_leaf([&](std::span<std::uint8_t> der) {
                    return table.write_leaf(session.get(), der.data(), der.size(), tls_auth::view(ch), tls_auth::view(sh)) == NX_READY;
                })) return std::unexpected(tls::ServerHandshakeIoError::crypto_error);
                return std::move(leaf);
            });
            return std::move(*handshake);
        }
    };

    namespace tls_auth_server {
        auto server_name(tls::ClientHello const& hello) -> nx_option_text {
            auto const* sni = hello.extension(0);
            if (!sni || sni->data.size() < 6) return {};
            auto data = tls_auth::Input(sni->data);
            auto count = data.size() - 5;
            if (data[2] || count > 253 || ((std::size_t{data[0]} << 8) | data[1]) != data.size() - 2 ||
                ((std::size_t{data[3]} << 8) | data[4]) != count) return {};
            return {reinterpret_cast<char const*>(data.data() + 5), count};
        }

        auto x25519_public(tls::ClientHello const& hello) -> nx_key_view {
            auto const* ext = hello.extension(51);
            if (!ext) return {};
            auto shares = tls::KeyShare::view_client(ext->data);
            if (!shares) return {};
            std::size_t cursor = 0;
            tls_auth::Input standalone, hybrid;
            while (auto share = shares->next(cursor)) {
                if (share->group == 0x001d) {
                    if (share->key_exchange.size() != 32 || !standalone.empty()) return {};
                    standalone = share->key_exchange;
                }
                if (share->group == 0x11ec) {
                    if (share->key_exchange.size() != 1216 || !hybrid.empty()) return {};
                    hybrid = share->key_exchange.last(32);
                }
            }
            return tls_auth::view(standalone.empty() ? hybrid : standalone);
        }

        auto fallback_connect(Session& session, corosio::io_context& context, TlsAuthServerProfile const& owned,
                              Clock::time_point limit) -> capy::task<capy::results<bool>> {
            auto connect = [&]() -> capy::task<bool> {
                if (Clock::now() >= limit) co_return false;
                std::vector<corosio::endpoint> endpoints;
                if (owned.fallback_resolver) {
                    auto resolved = co_await resolve_bootstrap(session, context, *owned.fallback_resolver, owned.fallback_host, owned.fallback_port, limit);
                    if (!resolved) co_return false;
                    endpoints = std::move(*resolved);
                } else {
                    auto resolved = co_await resolve_local(session, context, owned.fallback_host, owned.fallback_port, limit);
                    if (!resolved) co_return false;
                    endpoints = std::move(*resolved);
                }
                if (session.closed || endpoints.empty()) co_return false;
                std::erase_if(endpoints, [](auto const& endpoint) { return !valid_destination(endpoint); });
                if (endpoints.empty()) co_return false;
                auto [error, connected] = co_await corosio::timeout(corosio::connect(session.target, std::move(endpoints)), limit);
                (void)connected;
                if (error) session.target.close();
                co_return !error && !session.closed;
            };
            auto connected = co_await connect();
            // Signal the join to cancel its error watcher after dialing completes.
            co_return capy::results<bool>{std::make_error_code(std::errc::operation_canceled), connected};
        }

        auto establish(Session& session, corosio::io_context& context, TlsAuthServerProfile const& owned,
            std::shared_ptr<memory::Budget> budget, std::uint64_t start, std::uint64_t deadline, std::string_view protocol = {})
            -> capy::task<std::optional<tls::detail::ServerAsyncResult>> {
            constexpr std::size_t retained_limit = 131072;
            auto held = memory::Budget::reserve(budget, retained_limit + 16389 + 5 + 4096 +
                3 * 65539 + tls::ClientHelloStream::parsed_charge(65535));
            auto parser = tls::ClientHelloStream::create();
            if (!held || !parser) co_return std::nullopt;
            auto limit = session.started + std::chrono::seconds(10);
            std::array<std::uint8_t, 4096> input;
            std::span<std::uint8_t const> suffix;
            std::vector<std::uint8_t> retained;
            auto authentication = owned.auth.with_session(nullptr);
            auto fallback = false;
            while (!authentication) {
                auto [error, n] = co_await corosio::timeout(session.client.read_some(capy::mutable_buffer(input.data(), input.size())), limit);
                if (session.closed || (error && !capy::is_eof(error)) || n > input.size()) co_return std::nullopt;
                if (capy::is_eof(error) || !n) { fallback = true; break; }
                auto count = std::min(n, retained_limit - retained.size());
                auto incoming = std::span(input).first(count);
                retained.insert(retained.end(), incoming.begin(), incoming.end());
                suffix = std::span(input).subspan(count, n - count);
                if (retained.front() != 22 || retained.size() == retained_limit) { fallback = true; break; }
                while (!incoming.empty()) {
                    auto parsed = parser->feed(incoming);
                    if (!parsed) { fallback = true; break; }
                    if (parsed->hello) {
                        auto* server = Server::from_context(context);
                        auto now = platform::WallClock::seconds(server ? server->runtime_wall_clock().get() : nullptr);
                        if (now < 0) co_return std::nullopt;
                        auto const& hello = *parsed->hello;
                        auto view = nx_tls_peer_hello{tls_auth::view(parsed->message), tls_auth::view(hello.session_id),
                            server_name(hello), x25519_public(hello)};
                        void* opened = nullptr;
                        auto decision = owned.auth.table().accept_hello(owned.auth.config(), &view,
                            static_cast<std::uint64_t>(now), &opened);
                        authentication = owned.auth.with_session(opened);
                        if (decision == NX_TLS_AUTH_COVER) { fallback = true; break; }
                        if (decision != NX_READY || !authentication || !suffix.empty()) co_return std::nullopt;
                        break;
                    }
                    if (!parsed->consumed) break;
                    incoming = incoming.subspan(parsed->consumed);
                }
                if (fallback) break;
            }
            if (fallback) {
                auto [signal, connected, watch_result] = co_await capy::when_all(
                    fallback_connect(session, context, owned, limit), watch_client_error(session));
                (void)signal; (void)watch_result;
                if (!connected || session.closed) co_return std::nullopt;
                session.relaying = true; session.touched = Clock::now();
                session.lifetime_deadline = session.started + std::chrono::minutes(10);
                auto abortive = [](auto& socket) noexcept {
                    (void)socket.set_option(corosio::socket_option::linger(true, 0));
                };
                (void)co_await net::fallback(session.client, session.target, retained, suffix,
                    [&session] { session.touched = Clock::now(); }, abortive);
                co_return std::nullopt;
            }
            auto handshake = owned.handshake(std::move(authentication), start, deadline, budget, protocol);
            if (!handshake) co_return std::nullopt;
            auto result = co_await tls::detail::server_handshake(session.client, *handshake, budget, retained);
            if (!result || session.closed) co_return std::nullopt;
            co_return std::move(*result);
        }
    }
}
