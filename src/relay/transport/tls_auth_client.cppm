module;
#include "../../../include/nexus/protocol_tls_auth.h"
module relay:tls_auth_client;
import std;
import platform.wall_clock;
import config;
import net.stream_transform;
import crypto;
import relay.tls_auth_binding;
import tls.client_session_handshake;
import tls.certificate_trust;
import tls.client_handshake_io;
import tls.hello_config;
import tls.fingerprint;
import tls.profiles;
import quic.ech_config;
import capy;
import :types;

namespace relay::tls_dial {
    struct VerifyStatus { bool verified = false; };

    class AuthenticatedProfile {
        tls_auth::Profile auth_;
        std::optional<tls::FingerprintConfig> shape_;
        tls::ClientProfile profile_;

        [[nodiscard]] auto groups(this AuthenticatedProfile const& self) noexcept -> std::span<std::uint16_t const> {
            static constexpr std::array<std::uint16_t, 2> groups{0x11ec, 0x001d};
            if (self.profile_.hybrid_only) return std::span(groups).first<1>();
            if (self.profile_.key_share == 0x001d) return std::span(groups).last<1>();
            return groups;
        }

        [[nodiscard]] auto protocols(this AuthenticatedProfile const& self, std::array<std::string_view, 16>& storage)
            noexcept -> std::span<std::string_view const> {
            std::ranges::copy(self.profile_.alpn, storage.begin());
            return std::span(storage).first(self.profile_.alpn.size());
        }

        struct Verifier {
            AuthenticatedProfile const& profile;
            VerifyStatus& state;
            std::int64_t time;
            tls_auth::Profile::Session session;

            auto check(std::span<tls_auth::Input const> chain, tls_auth::Input ch, tls_auth::Input sh) const -> bool {
                if (chain.empty()) return false;
                auto result = profile.auth_.table().verify_leaf(session.get(), tls_auth::view(chain.front()),
                    tls_auth::view(ch), tls_auth::view(sh));
                if (result == NX_READY) { state.verified = true; return true; }
                if (result != NX_TLS_AUTH_COVER || !profile.profile_.anchors) return false;
                auto const& name = profile.profile_.server_name;
                return tls::verify_server_certificate_chain(chain, profile.profile_.anchors, tls::PeerNameKind::dns,
                    {reinterpret_cast<std::uint8_t const*>(name.data()), name.size()}, time).has_value();
            }

            auto bind_hellos(tls_auth::Input ch, tls_auth::Input sh) && -> tls::CertificateVerifier {
                if (!(profile.auth_.plan().flags & NX_TLS_AUTH_TRANSCRIPT)) {
                    return [verify = std::move(*this)](std::span<tls_auth::Input const> chain) {
                        return verify.check(chain, {}, {});
                    };
                }
                return [verify = std::move(*this), ch_copy = crypto::Bytes(ch.begin(), ch.end()),
                        sh_copy = crypto::Bytes(sh.begin(), sh.end())](std::span<tls_auth::Input const> chain) {
                    return verify.check(chain, ch_copy, sh_copy);
                };
            }
        };

        auto authenticate(tls::ClientHelloDriver& driver, std::int64_t time, VerifyStatus& state) const
            -> std::expected<void, tls::ClientHelloDriverError> {
            return driver.authenticate_first([&](tls_auth::Input wire, crypto::X25519Private const& secret)
                -> std::expected<tls::ClientHelloAuthentication, tls::ClientHelloDriverError> {
                auto agree = [](void const* context, std::uint8_t const* peer, std::uint8_t* output) noexcept -> int {
                    try {
                        auto shared = static_cast<crypto::X25519Private const*>(context)->agree({peer, 32});
                        if (!shared) return -1;
                        std::ranges::copy(shared->view(), output);
                        return 0;
                    } catch (...) { return -1; }
                };
                tls::ClientHelloAuthentication result;
                result.session_id_size = auth_.plan().session_id_size;
                auto session = auth_.with_session(auth_.table().client_start(auth_.config(), tls_auth::view(wire),
                    static_cast<std::uint64_t>(time), &secret, agree, result.session_id.data(), result.session_id_size));
                if (!session) return std::unexpected(tls::ClientHelloDriverError::crypto_error);
                result.verifier = Verifier{*this, state, time, std::move(session)};
                return result;
            });
        }

    public:
        [[nodiscard]] static auto load(config::TcpProxyTls const& source, std::string_view default_alpn,
                                       net::StreamTransformProfile transform = {})
            -> std::expected<AuthenticatedProfile, std::string> {
            if (!source.authentication || source.server_name.empty() || !source.ca_file.empty() ||
                source.ech.dns || !source.ech.config_file.empty() || !source.certificate_sha256.empty() ||
                source.fingerprint == TlsFingerprint::tls12 || source.alpn.size() > 16)
                return std::unexpected("invalid TLS authentication settings");
            AuthenticatedProfile result;
            auto& profile = result.profile_;
            auto auth = tls_auth::Profile::load(*source.authentication, true);
            if (!auth) return std::unexpected(std::move(auth.error()));
            result.auth_ = std::move(*auth);
            if (auto anchors = tls::load_shared_system_trust_bundle()) profile.anchors = std::move(*anchors);
            profile.server_name = source.server_name;
            profile.key_share = source.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
            profile.hybrid_only = source.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only;
            profile.alpn = source.alpn;
            if (profile.alpn.empty() && !default_alpn.empty()) profile.alpn.emplace_back(default_alpn);
            profile.transform = std::move(transform);
            auto const& frag = source.tls_fragment;
            profile.tls_fragment = {.enabled = frag.enabled, .record_fragment = frag.record_fragment,
                .min_bytes = frag.min_bytes, .max_bytes = frag.max_bytes, .fallback_delay_ms = frag.fallback_delay_ms};
            std::array<std::string_view, 16> storage;
            auto protocols = result.protocols(storage);
            if (source.fingerprint != TlsFingerprint::native || source.record_size_limit) {
                auto& shape = result.shape_.emplace(tls::make_profile_fingerprint_config(source.fingerprint,
                    profile.key_share, profile.hybrid_only, tls::HandshakeTransport::tcp, source.record_size_limit));
                if (!shape.group_count && source.key_exchange == config::TlsKeyExchange::x25519_mlkem768) {
                    shape.group_count = shape.key_share_count = 2;
                    shape.group_order = {0x11ec, 0x001d};
                    shape.key_share_groups = {0x11ec, 0x001d, 0};
                }
                if (!tls::validate_fingerprint_config(profile.server_name, protocols, shape,
                        tls::HandshakeTransport::tcp, {}, std::uint16_t{0x0807}, false))
                    return std::unexpected("invalid TLS authentication fingerprint");
            } else if (!tls::validate_client_hello_params(profile.server_name, protocols, result.groups()))
                return std::unexpected("invalid TLS authentication server name or ClientHello");
            return result;
        }

        [[nodiscard]] auto profile(this AuthenticatedProfile const& self) noexcept -> tls::ClientProfile const& {
            return self.profile_;
        }
        auto set_wall_clock(std::shared_ptr<platform::WallClock> clock) noexcept -> void { profile_.wall_clock = std::move(clock); }

        auto cover_request(tls_auth::Input alpn, std::span<std::uint8_t> output) const -> std::size_t {
            auto* request = auth_.table().cover_request;
            if (!request) return 0;
            auto size = request(auth_.config(), {profile_.server_name.data(), profile_.server_name.size()},
                {reinterpret_cast<char const*>(alpn.data()), alpn.size()}, output.data(), output.size());
            return size <= output.size() ? size : 0;
        }

        [[nodiscard]] auto handshake(this AuthenticatedProfile const& self, std::uint64_t now, std::uint64_t deadline,
                                      std::int64_t time, VerifyStatus& state)
            -> std::expected<tls::ClientHandshakeIo, std::string> {
            if (!std::in_range<std::uint32_t>(time)) return std::unexpected("invalid TLS authentication time");
            auto const& profile = self.profile_;
            auto finish = [&](tls::ClientHello hello, std::span<std::uint16_t const> groups)
                -> std::expected<tls::ClientHandshakeIo, std::string> {
                state.verified = false;
                hello.session_id.assign(self.auth_.plan().session_id_size, 0);
                if (!crypto::random_bytes(hello.random)) return std::unexpected("cannot generate TLS hello random");
                auto driver = tls::ClientHelloDriver::create(std::move(hello), groups);
                if (!driver || !self.authenticate(*driver, time, state))
                    return std::unexpected("TLS client authentication failed");
                auto session = tls::ClientSessionHandshake::create_authenticated(std::move(*driver));
                if (!session) return std::unexpected("cannot begin authenticated TLS");
                auto io = tls::ClientHandshakeIo::create(std::move(*session), now, deadline);
                if (!io) return std::unexpected("invalid TLS handshake deadline");
                io->set_fragment_options(profile.tls_fragment);
                return std::move(*io);
            };
            std::array<std::string_view, 16> storage;
            auto alpn = self.protocols(storage);
            if (self.shape_) {
                auto shape = tls::make_fingerprint_hello(profile.server_name, alpn, *self.shape_,
                    tls::HandshakeTransport::tcp, {}, std::uint16_t{0x0807}, false);
                if (!shape) return std::unexpected("invalid TLS authentication fingerprint");
                return finish(std::move(shape->hello), shape->initial_groups());
            }
            auto hello = tls::make_client_hello(profile.server_name, alpn, self.groups());
            if (!hello) return std::unexpected("invalid TLS authentication ClientHello");
            return finish(std::move(*hello), self.groups());
        }
    };

    // Attempt state belongs to a physical connection, even when its
    // immutable credentials are shared by independent pooled streams.
    class Profile {
        std::variant<tls::ShapedClientProfile, AuthenticatedProfile> value_;
    public:
        Profile(tls::ShapedClientProfile value) : value_(std::move(value)) {}
        Profile(AuthenticatedProfile value) : value_(std::move(value)) {}
        [[nodiscard]] auto profile(this Profile const& self) noexcept -> tls::ClientProfile const& {
            return std::visit([](auto const& p) -> tls::ClientProfile const& { return p.profile(); }, self.value_);
        }
        [[nodiscard]] auto regular(this Profile const& self) noexcept -> tls::ShapedClientProfile const* {
            return std::get_if<tls::ShapedClientProfile>(&self.value_);
        }
        [[nodiscard]] auto authenticated(this Profile const& self) noexcept -> AuthenticatedProfile const* {
            return std::get_if<AuthenticatedProfile>(&self.value_);
        }
        auto require_tls13(this Profile& self) noexcept -> void {
            if (auto* p = std::get_if<tls::ShapedClientProfile>(&self.value_)) p->require_tls13();
        }
    };

    struct Attempt {
        tls::ShapedClientProfile const* ordinary;
        AuthenticatedProfile const* custom;
        mutable VerifyStatus status;

        explicit Attempt(Profile const& profile) noexcept : ordinary(profile.regular()), custom(profile.authenticated()) {}
        explicit Attempt(tls::ShapedClientProfile const& profile) noexcept : ordinary(&profile), custom(nullptr) {}

        [[nodiscard]] auto profile() const noexcept -> tls::ClientProfile const& {
            return ordinary ? ordinary->profile() : custom->profile();
        }

        [[nodiscard]] auto stream_transform(this Attempt const& self) noexcept -> net::StreamTransformProfile const& {
            return self.ordinary ? self.ordinary->stream_transform() : self.custom->profile().transform;
        }
        [[nodiscard]] auto handshake(this Attempt const& self, std::uint64_t now, std::uint64_t until, std::int64_t time,
                                     std::span<std::uint8_t const> target = {}, quic::EchConfig const* ech = nullptr)
            -> std::expected<tls::ClientHandshakeIo, std::string> {
            if (self.ordinary) return self.ordinary->handshake(now, until, time, target, ech);
            if (ech) return std::unexpected("TLS authentication cannot use ECH");
            return self.custom->handshake(now, until, time, self.status);
        }
        [[nodiscard]] auto verified(this Attempt const& self) noexcept -> bool {
            return !self.custom || self.status.verified;
        }
    };
}
