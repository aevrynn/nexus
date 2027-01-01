module relay:reality_client;
import std;
import config;
import crypto;
import reality.client;
import tls.client_handshake_io;
import tls.hello_config;
import tls.fingerprint;
import tls.profiles;
import quic.ech_config;
import capy;
import :types;

namespace relay::tls_dial {
    class AuthenticatedProfile {
        config::RealityClient identity_;
        std::shared_ptr<crypto::Mldsa65Public const> verifier_;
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

    public:
        [[nodiscard]] static auto load(config::TcpProxyTls const& source, std::string_view default_alpn,
                                       net::finalmask::Config const* mask = nullptr)
            -> std::expected<AuthenticatedProfile, std::string> {
            if (!source.reality || source.server_name.empty() || !source.ca_file.empty() ||
                source.ech.dns || !source.ech.config_file.empty() || !source.certificate_sha256.empty() ||
                source.fingerprint == TlsFingerprint::tls12 || source.alpn.size() > 16)
                return std::unexpected("invalid REALITY TLS settings");
            AuthenticatedProfile result;
            auto& profile = result.profile_;
            result.identity_ = *source.reality;
            // BoringSSL rejects low-order points on agreement. Check the
            // configured peer at binding, before offering a live connection.
            auto test = crypto::X25519Private::generate();
            if (!test || !test->agree(result.identity_.public_key)) return std::unexpected("invalid REALITY public key");
            if (!result.identity_.mldsa65_verify.empty()) {
                auto key = crypto::Mldsa65Public::from_bytes(result.identity_.mldsa65_verify);
                if (!key) return std::unexpected("invalid REALITY ML-DSA-65 key");
                result.verifier_ = std::make_shared<crypto::Mldsa65Public>(std::move(*key));
            }
            if (auto anchors = tls::load_shared_system_trust_bundle()) profile.anchors = std::move(*anchors);
            profile.server_name = source.server_name;
            profile.key_share = source.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
            profile.hybrid_only = source.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only;
            profile.alpn = source.alpn;
            if (profile.alpn.empty() && !default_alpn.empty()) profile.alpn.emplace_back(default_alpn);
            if (mask && mask->has_tcp()) profile.finalmask_tcp = mask->tcp;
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
                    return std::unexpected("invalid REALITY fingerprint");
            } else if (!tls::validate_client_hello_params(profile.server_name, protocols, result.groups()))
                return std::unexpected("invalid REALITY server name or ClientHello");
            return result;
        }

        [[nodiscard]] auto profile(this AuthenticatedProfile const& self) noexcept -> tls::ClientProfile const& {
            return self.profile_;
        }

        [[nodiscard]] auto handshake(this AuthenticatedProfile const& self, std::uint64_t now, std::uint64_t deadline,
                                      std::int64_t time, std::shared_ptr<reality::ClientVerifyStatus>& state)
            -> std::expected<tls::ClientHandshakeIo, std::string> {
            if (!std::in_range<std::uint32_t>(time)) return std::unexpected("invalid REALITY time");
            auto const& profile = self.profile_;
            auto finish = [&](tls::ClientHello hello, std::span<std::uint16_t const> groups)
                -> std::expected<tls::ClientHandshakeIo, std::string> {
                state = std::make_shared<reality::ClientVerifyStatus>();
                reality::Identity identity{{26, 11, 9}, static_cast<std::uint32_t>(time), self.identity_.short_id};
                auto session = reality::create_client_session(std::move(hello), groups, self.identity_.public_key,
                    identity, self.verifier_, {profile.server_name, profile.anchors, time, state});
                if (!session) return std::unexpected("REALITY client authentication failed");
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
                if (!shape) return std::unexpected("invalid REALITY fingerprint");
                return finish(std::move(shape->hello), shape->initial_groups());
            }
            auto hello = tls::make_client_hello(profile.server_name, alpn, self.groups());
            if (!hello) return std::unexpected("invalid REALITY ClientHello");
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
        mutable std::shared_ptr<reality::ClientVerifyStatus> status;

        explicit Attempt(Profile const& profile) noexcept : ordinary(profile.regular()), custom(profile.authenticated()) {}
        explicit Attempt(tls::ShapedClientProfile const& profile) noexcept : ordinary(&profile), custom(nullptr) {}

        [[nodiscard]] auto finalmask_tcp(this Attempt const& self) noexcept -> std::span<net::finalmask::TcpMaskEntry const> {
            return self.ordinary ? self.ordinary->finalmask_tcp() :
                                   std::span<net::finalmask::TcpMaskEntry const>(self.custom->profile().finalmask_tcp);
        }
        [[nodiscard]] auto handshake(this Attempt const& self, std::uint64_t now, std::uint64_t until, std::int64_t time,
                                     std::span<std::uint8_t const> target = {}, quic::EchConfig const* ech = nullptr)
            -> std::expected<tls::ClientHandshakeIo, std::string> {
            if (self.ordinary) return self.ordinary->handshake(now, until, time, target, ech);
            if (ech) return std::unexpected("REALITY cannot use ECH");
            return self.custom->handshake(now, until, time, self.status);
        }
        [[nodiscard]] auto verified(this Attempt const& self) noexcept -> bool {
            return !self.custom || (self.status && self.status->reality_verified.load(std::memory_order_acquire));
        }
    };
}
