export module vless.client_profile;
import std;
import containers.flat_hash_map;
import utility;
import config;
import rulefile;
import vless;
import vless.encryption_config;
import vless.encryption_session;
import crypto;
import reality.client;
import tls.certificate_trust;
import tls.client_handshake_io;
import tls.encrypted_extensions;
import tls.fingerprint;
import tls.hello_config;
import tls.outbound_fragment;
import tls.tls12_client;
import httpupgrade;
import platform.ip_address;
import platform.os_fs;
import quic.ech_config;
import net.finalmask_config;

export namespace vless::detail {
    // Prepared once before accepting clients. The CA bundle is a shared immutable snapshot; every
    // handshake gets fresh random values, current verification time and its own deadline.
    struct ClientProfile {
        struct Extras {
            std::vector<std::array<std::uint8_t,32>> certificate_pins;
            tls::OutboundFragmentOptions tls_fragment{};
            std::vector<std::string> custom_alpn;
            std::shared_ptr<crypto::Mldsa65Public const> reality_mldsa65_verify;
            std::shared_ptr<vless::encryption::ClientContext> encryption;
            net::finalmask::Config finalmask{};
        };
        std::string host;
        std::uint16_t port;
        std::array<std::uint8_t,16> user;
        std::string server_name;
        tls::SharedTrustAnchors anchors;
        config::TlsKeyExchange key_exchange;
        utility::IndirectOptional<config::VlessOutbound::Reality> reality;
        bool vision=false;
        utility::IndirectOptional<httpupgrade::Profile> transport;
        config::TlsFingerprint fingerprint=config::TlsFingerprint::native;
        std::optional<std::uint16_t> record_size_limit;
        bool packetaddr=false,fixed_udp=false,has_tls=true;
        utility::IndirectOptional<Extras> extras;

        [[nodiscard]] auto certificate_pins_view() const noexcept -> std::span<std::array<std::uint8_t,32> const> {
            return extras ? std::span<std::array<std::uint8_t,32> const>{extras->certificate_pins}
                          : std::span<std::array<std::uint8_t,32> const>{};
        }
        [[nodiscard]] auto tls_fragment_options() const noexcept -> tls::OutboundFragmentOptions {
            return extras ? extras->tls_fragment : tls::OutboundFragmentOptions{};
        }
        [[nodiscard]] auto custom_alpn_view() const noexcept -> std::span<std::string const> {
            return extras ? std::span<std::string const>{extras->custom_alpn} : std::span<std::string const>{};
        }
        [[nodiscard]] auto reality_mldsa65_verify() const noexcept -> std::shared_ptr<crypto::Mldsa65Public const> {
            return extras ? extras->reality_mldsa65_verify : nullptr;
        }
        [[nodiscard]] auto encryption_context() const noexcept -> std::shared_ptr<vless::encryption::ClientContext> {
            return extras ? extras->encryption : nullptr;
        }
        [[nodiscard]] auto finalmask_tcp() const noexcept -> std::span<net::finalmask::TcpMaskEntry const> {
            return extras ? std::span<net::finalmask::TcpMaskEntry const>{extras->finalmask.tcp}
                          : std::span<net::finalmask::TcpMaskEntry const>{};
        }

        [[nodiscard]] static auto is_low_order_x25519(std::array<std::uint8_t,32> const& key) noexcept -> bool {
            std::array<std::uint8_t,32> u = key;
            u[31] &= 0x7fu;
            static constexpr std::array<std::array<std::uint8_t,32>,7> kLowOrder{{
                {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
                 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
                {0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
                 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
                {0xe0,0xeb,0x7a,0x7c,0x3b,0x41,0xb8,0xae,0x16,0x56,0xe3,0xfa,0xf1,0x9f,0xc4,0x6a,
                 0xda,0x09,0x8d,0xeb,0x9c,0x32,0xb1,0xfd,0x86,0x62,0x05,0x16,0x5f,0x49,0xb8,0x00},
                {0x5f,0x9c,0x95,0xbc,0xa3,0x50,0x8c,0x24,0xb1,0xd0,0xb1,0x55,0x9c,0x83,0xef,0x5b,
                 0x04,0x44,0x5c,0xc4,0x58,0x1c,0x8e,0x86,0xd8,0x22,0x4e,0xdd,0xd0,0x9f,0x11,0x57},
                {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
                {0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
                {0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},
            }};
            return std::ranges::any_of(kLowOrder,[&](auto const& bad) { return u==bad; });
        }

        [[nodiscard]] auto validate(std::span<std::string_view const> application_protocols={},
                                    quic::EchConfig const* ech=nullptr) const -> std::expected<void, std::string> {
            constexpr std::array<std::uint16_t,1> classical{0x001d};
            constexpr std::array<std::uint16_t,2> hybrid{0x11ec,0x001d};
            constexpr std::array<std::uint16_t,1> hybrid_only{0x11ec};
            auto use_hybrid=key_exchange!=config::TlsKeyExchange::x25519;
            auto groups=key_exchange==config::TlsKeyExchange::x25519_mlkem768_only ? std::span<std::uint16_t const>{hybrid_only} :
                use_hybrid ? std::span<std::uint16_t const>{hybrid} : std::span<std::uint16_t const>{classical};
            constexpr std::array<std::string_view,1> h1{"http/1.1"};
            auto custom_alpn=custom_alpn_view();
            std::vector<std::string_view> custom_alpn_views;
            if (!custom_alpn.empty()) {
                custom_alpn_views.reserve(custom_alpn.size());
                for (auto const& proto:custom_alpn) custom_alpn_views.push_back(proto);
            }
            auto alpn=!application_protocols.empty() ? application_protocols :
                !custom_alpn_views.empty() ? std::span<std::string_view const>(custom_alpn_views) :
                transport ? std::span<std::string_view const>(h1) : std::span<std::string_view const>{};
            auto ip=reality ? std::optional<platform::IpAddress>{} : platform::parse_ip_address(server_name);
            if (ech && (reality || ip)) return std::unexpected("VLESS ECH requires ordinary TLS with a DNS server-name");
            auto sni=ip ? std::optional<std::string_view>{} : std::optional<std::string_view>{server_name};
            if (fingerprint==config::TlsFingerprint::tls12) {
                if (ech) return std::unexpected("VLESS ECH requires TLS 1.3");
                if (reality || vision || use_hybrid || record_size_limit)
                    return std::unexpected("VLESS TLS 1.2 requires ordinary TLS, X25519 and the default record size");
                constexpr std::array<std::uint16_t,4> tls12_groups{29,23,24,25};
                if (!tls::validate_client_hello_params(sni,alpn,tls12_groups) || !anchors || !anchors->valid_limits)
                    return std::unexpected("invalid VLESS TLS 1.2 configuration");
                return {};
            }
            if (fingerprint!=config::TlsFingerprint::native || record_size_limit) {
                auto resolved=tls::parse_fingerprint(config::tls_fingerprint_name(fingerprint));
                if (!resolved) return std::unexpected("invalid TLS fingerprint configuration");
                auto primary=use_hybrid ? std::uint16_t{0x11ec} : std::uint16_t{0x001d};
                auto shape_config=tls::make_profile_fingerprint_config(*resolved,primary,
                    key_exchange==config::TlsKeyExchange::x25519_mlkem768_only,tls::HandshakeTransport::tcp,record_size_limit);
                if ((vision && !reality) || ech) shape_config.allow_tls12=false;
                if (reality && key_exchange==config::TlsKeyExchange::x25519_mlkem768 && !shape_config.group_count) {
                    shape_config.group_count=2;
                    shape_config.group_order={hybrid[0],hybrid[1]};
                    shape_config.key_share_count=2;
                    shape_config.key_share_groups={hybrid[0],hybrid[1],0};
                }
                constexpr std::uint16_t ed25519=0x0807;
                if (!tls::validate_fingerprint_config(sni,alpn,shape_config,tls::HandshakeTransport::tcp,{},
                        reality ? std::optional{ed25519} : std::nullopt,ech!=nullptr))
                    return std::unexpected("invalid TLS fingerprint configuration");
                if (reality) {
                    if (is_low_order_x25519(reality->public_key))
                        return std::unexpected("invalid Reality client configuration");
                    return {};
                }
                if (!anchors || !anchors->valid_limits)
                    return std::unexpected("invalid TLS handshake deadline");
                return {};
            }
            if (!tls::validate_client_hello_params(sni,alpn,groups))
                return std::unexpected("invalid TLS server name or ClientHello");
            if (reality) {
                if (is_low_order_x25519(reality->public_key))
                    return std::unexpected("invalid Reality client configuration");
                return {};
            }
            if (!anchors || !anchors->valid_limits)
                return std::unexpected("invalid TLS handshake deadline");
            return {};
        }

        [[nodiscard]] auto accepts_alpn(tls::EncryptedExtensions const* negotiated) const noexcept -> bool {
            return !transport || (negotiated && negotiated->alpn &&
                std::ranges::equal(*negotiated->alpn,std::string_view("http/1.1")));
        }

        [[nodiscard]] auto handshake(std::uint64_t now, std::uint64_t deadline,
                                     std::int64_t verification_time,
                                     std::span<std::string_view const> application_protocols={},
                                     quic::EchConfig const* ech=nullptr,
                                     std::shared_ptr<reality::ClientVerifyStatus>* reality_status=nullptr) const
            -> std::expected<tls::ClientHandshakeIo, std::string> {
            constexpr std::array<std::uint16_t,1> classical{0x001d};
            constexpr std::array<std::uint16_t,2> hybrid{0x11ec,0x001d};
            constexpr std::array<std::uint16_t,1> hybrid_only{0x11ec};
            auto use_hybrid=key_exchange!=config::TlsKeyExchange::x25519;
            auto groups=key_exchange==config::TlsKeyExchange::x25519_mlkem768_only ? std::span<std::uint16_t const>{hybrid_only} :
                use_hybrid ? std::span<std::uint16_t const>{hybrid} : std::span<std::uint16_t const>{classical};
            constexpr std::array<std::string_view,1> h1{"http/1.1"};
            auto custom_alpn=custom_alpn_view();
            std::vector<std::string_view> custom_alpn_views;
            if (!custom_alpn.empty()) {
                custom_alpn_views.reserve(custom_alpn.size());
                for (auto const& proto:custom_alpn) custom_alpn_views.push_back(proto);
            }
            auto alpn=!application_protocols.empty() ? application_protocols :
                !custom_alpn_views.empty() ? std::span<std::string_view const>(custom_alpn_views) :
                transport ? std::span<std::string_view const>(h1) : std::span<std::string_view const>{};
            // Reality authenticates its cover name through SNI. Only ordinary
            // PKI TLS can use a numeric address as the certificate identity.
            auto ip=reality ? std::optional<platform::IpAddress>{} : platform::parse_ip_address(server_name);
            if (ech && (reality || ip)) return std::unexpected("VLESS ECH requires ordinary TLS with a DNS server-name");
            auto sni=ip ? std::optional<std::string_view>{} : std::optional<std::string_view>{server_name};
            if (fingerprint==config::TlsFingerprint::tls12) {
                if (ech) return std::unexpected("VLESS ECH requires TLS 1.3");
                if (reality || vision || use_hybrid || record_size_limit)
                    return std::unexpected("VLESS TLS 1.2 requires ordinary TLS, X25519 and the default record size");
                auto identity=ip ? crypto::Bytes(ip->view().begin(),ip->view().end()) : crypto::Bytes(server_name.begin(),server_name.end());
                auto session=tls::Tls12Client::create(sni,alpn,anchors,std::move(identity),
                    ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns,verification_time);
                if (!session) return std::unexpected("invalid VLESS TLS 1.2 configuration");
                auto pins=certificate_pins_view();
                session->set_certificate_pins(pins);
                auto io=tls::ClientHandshakeIo::create(std::move(*session),now,deadline);
                if (!io) return std::unexpected("invalid TLS handshake deadline");
                io->set_fragment_options(tls_fragment_options());
                return std::move(*io);
            }
            if (fingerprint!=config::TlsFingerprint::native || record_size_limit) {
                auto resolved=tls::parse_fingerprint(config::tls_fingerprint_name(fingerprint));
                if (!resolved) return std::unexpected("invalid TLS fingerprint configuration");
                auto primary=use_hybrid ? std::uint16_t{0x11ec} : std::uint16_t{0x001d};
                auto shape_config=tls::make_profile_fingerprint_config(*resolved,primary,
                    key_exchange==config::TlsKeyExchange::x25519_mlkem768_only,tls::HandshakeTransport::tcp,record_size_limit);
                if ((vision && !reality) || ech) shape_config.allow_tls12=false;
                if (reality && key_exchange==config::TlsKeyExchange::x25519_mlkem768 && !shape_config.group_count) {
                    shape_config.group_count=2;
                    shape_config.group_order={hybrid[0],hybrid[1]};
                    shape_config.key_share_count=2;
                    shape_config.key_share_groups={hybrid[0],hybrid[1],0};
                }
                // Reality authenticates the peer with an Ed25519 credential.
                constexpr std::uint16_t ed25519=0x0807;
                auto shape=tls::make_fingerprint_hello(sni,alpn,shape_config,tls::HandshakeTransport::tcp,{},
                    reality ? std::optional{ed25519} : std::nullopt,ech!=nullptr);
                if (!shape) return std::unexpected("invalid TLS fingerprint configuration");
                if (reality) {
                    if (verification_time<0 || static_cast<std::uint64_t>(verification_time)>std::numeric_limits<std::uint32_t>::max()) return std::unexpected("invalid Reality time");
                    reality::Identity identity{{26,11,9},static_cast<std::uint32_t>(verification_time),reality->short_id};
                    reality::FallbackWebPkiConfig fb{};
                    if (reality_status) {
                        *reality_status = std::make_shared<reality::ClientVerifyStatus>();
                        if (anchors && !server_name.empty()) fb = {server_name, anchors, verification_time, *reality_status};
                        else fb.status = *reality_status;
                    }
                    auto session=reality::create_client_session(std::move(shape->hello),shape->initial_groups(),reality->public_key,identity,reality_mldsa65_verify(),std::move(fb));
                    if (!session) return std::unexpected("invalid Reality client configuration");
                    auto io=tls::ClientHandshakeIo::create(std::move(*session),now,deadline);
                    if (!io) return std::unexpected("invalid TLS handshake deadline");
                    io->set_fragment_options(tls_fragment_options());
                    return std::move(*io);
                }
                auto name=ip ? ip->view() : std::span(reinterpret_cast<std::uint8_t const*>(server_name.data()),server_name.size());
                auto scope=std::format("vless:{}:{}",host,port);
                auto target=std::span(reinterpret_cast<std::uint8_t const*>(scope.data()),scope.size());
                auto io=tls::ClientHandshakeIo::create(std::move(shape->hello),shape->initial_groups(),anchors,
                    ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns,name,verification_time,now,deadline,
                    vision || !verification_time ? std::span<std::uint8_t const>{} : target,certificate_pins_view(),ech);
                if (!io) return std::unexpected("invalid TLS handshake deadline");
                io->set_fragment_options(tls_fragment_options());
                return std::move(*io);
            }
            auto hello=tls::make_client_hello(sni,alpn,groups);
            if (!hello) return std::unexpected("invalid TLS server name or ClientHello");
            if (reality) {
                if (verification_time<0 || static_cast<std::uint64_t>(verification_time)>std::numeric_limits<std::uint32_t>::max()) return std::unexpected("invalid Reality time");
                reality::Identity identity{{26,11,9},static_cast<std::uint32_t>(verification_time),reality->short_id};
                reality::FallbackWebPkiConfig fb{};
                if (reality_status) {
                    *reality_status = std::make_shared<reality::ClientVerifyStatus>();
                    if (anchors && !server_name.empty()) fb = {server_name, anchors, verification_time, *reality_status};
                    else fb.status = *reality_status;
                }
                auto session=reality::create_client_session(std::move(*hello),groups,reality->public_key,identity,reality_mldsa65_verify(),std::move(fb));
                if (!session) return std::unexpected("invalid Reality client configuration");
                auto io=tls::ClientHandshakeIo::create(std::move(*session),now,deadline);
                if (!io) return std::unexpected("invalid TLS handshake deadline");
                io->set_fragment_options(tls_fragment_options());
                return std::move(*io);
            }
            auto identity=ip ? crypto::Bytes(ip->view().begin(),ip->view().end()) : crypto::Bytes(server_name.begin(),server_name.end());
            auto scope=std::format("vless:{}:{}",host,port);
            auto target=std::span(reinterpret_cast<std::uint8_t const*>(scope.data()),scope.size());
            auto io=tls::ClientHandshakeIo::create(std::move(*hello),groups,anchors,
                ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns,identity,verification_time,now,deadline,
                vision || !verification_time ? std::span<std::uint8_t const>{} : target,certificate_pins_view(),ech);
            if (!io) return std::unexpected("invalid TLS handshake deadline");
            io->set_fragment_options(tls_fragment_options());
            return std::move(*io);
        }

        struct LoadCache {
            containers::FlatStringMap<std::array<std::uint8_t, 16>> uuids;
            containers::FlatStringMap<tls::SharedTrustAnchors> anchors;
            ~LoadCache() {
                for (auto& [_, u] : uuids) utility::secure_zero(u.data(), u.size());
            }
        };
        static auto active_load_cache() noexcept -> LoadCache*& {
            thread_local LoadCache* ptr = nullptr;
            return ptr;
        }
        struct LoadScope {
            LoadCache cache;
            LoadCache* prev;
            LoadScope() noexcept : prev(active_load_cache()) { active_load_cache() = &cache; }
            ~LoadScope() noexcept { active_load_cache() = prev; }
            LoadScope(LoadScope const&) = delete;
            auto operator=(LoadScope const&) -> LoadScope& = delete;
        };

        [[nodiscard]] static auto load(config::VlessOutbound const& config)
            -> std::expected<ClientProfile, std::string> {
            if (config.key_exchange!=config::TlsKeyExchange::x25519 && config.key_exchange!=config::TlsKeyExchange::x25519_mlkem768 && config.key_exchange!=config::TlsKeyExchange::x25519_mlkem768_only)
                return std::unexpected("invalid TLS key exchange");
            std::shared_ptr<vless::encryption::ClientContext> enc_ctx;
            if (!config.encryption.empty() && config.encryption != "none") {
                if (config.vision) return std::unexpected("VLESS encryption cannot be combined with vision");
                auto parsed_enc = vless::encryption::parse_client_config(config.encryption);
                if (!parsed_enc) return std::unexpected("invalid VLESS encryption: " + parsed_enc.error());
                if (*parsed_enc) {
                    auto created = vless::encryption::ClientContext::create(**parsed_enc);
                    if (!created) return std::unexpected("invalid VLESS encryption: " + created.error());
                    enc_ctx = std::move(*created);
                }
            }
            bool const has_tls = config.reality.has_value() || !config.ca_file.empty();
            if (config.host.empty() || config.host.size()>253 || !config.port ||
                std::ranges::any_of(config.host,[](unsigned char c) { return c<33 || c>126; }) ||
                (!has_tls && !enc_ctx) ||
                (has_tls && !config.reality && !platform::is_absolute_path(config.ca_file)) ||
                (config.reality && !config.ca_file.empty()))
                return std::unexpected("invalid VLESS server or CA path");
            auto* batch = active_load_cache();
            std::array<std::uint8_t,16> user_bytes{};
            bool user_loaded = false;
            if (batch) {
                if (auto it = batch->uuids.find(config.uuid_file.str()); it != batch->uuids.end()) {
                    user_bytes = it->second;
                    user_loaded = true;
                }
            }
            if (!user_loaded) {
                auto secret=rulefile::read_password_file(config.uuid_file);
                if (!secret) return std::unexpected("UUID file: " + secret.error());
                auto parsed=parse_user_id(*secret);
                crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(secret->data()), secret->size()));
                if (!parsed) return std::unexpected("UUID file must contain a canonical UUID");
                user_bytes = *parsed;
                if (batch) batch->uuids.emplace(config.uuid_file.str(), user_bytes);
            }
            tls::SharedTrustAnchors anchors;
            if (has_tls && !config.reality) {
                if (batch) {
                    if (auto it = batch->anchors.find(config.ca_file.str()); it != batch->anchors.end()) anchors = it->second;
                }
                if (!anchors) {
                    auto loaded=tls::load_shared_trust_bundle(config.ca_file);
                    if (!loaded) return std::unexpected("cannot load TLS CA bundle");
                    anchors=std::move(*loaded);
                    if (batch) batch->anchors.emplace(config.ca_file.str(), anchors);
                }
            } else if (config.reality) {
                if (auto sys = tls::load_shared_system_trust_bundle()) anchors = std::move(*sys);
            }
            ClientProfile profile{config.host,config.port,user_bytes,config.server_name,std::move(anchors),config.key_exchange,config.reality,config.vision};
            profile.fingerprint=config.fingerprint;profile.record_size_limit=config.record_size_limit;
            profile.packetaddr=config.packetaddr;
            profile.fixed_udp=config.fixed_udp;
            profile.has_tls=has_tls;
            auto const pins = config.effective_certificate_sha256();
            auto const alpn = config.effective_alpn();
            auto const& frag = config.effective_tls_fragment();
            std::shared_ptr<crypto::Mldsa65Public const> reality_mldsa65;
            if (config.reality && !config.reality->mldsa65_verify.empty()) {
                auto parsed_mldsa=crypto::Mldsa65Public::from_bytes(config.reality->mldsa65_verify);
                if (!parsed_mldsa) return std::unexpected("invalid Reality ML-DSA-65 verify key");
                reality_mldsa65=std::make_shared<crypto::Mldsa65Public>(std::move(*parsed_mldsa));
            }
            bool const has_finalmask = config.finalmask && !config.finalmask->empty();
            if (!pins.empty() || !alpn.empty() || frag.enabled || frag.record_fragment || reality_mldsa65 || enc_ctx || has_finalmask) {
                profile.extras.emplace(Extras{
                    .certificate_pins={pins.begin(), pins.end()},
                    .tls_fragment={
                        .enabled=frag.enabled,
                        .record_fragment=frag.record_fragment,
                        .min_bytes=frag.min_bytes,
                        .max_bytes=frag.max_bytes,
                        .fallback_delay_ms=frag.fallback_delay_ms,
                    },
                    .custom_alpn={alpn.begin(), alpn.end()},
                    .reality_mldsa65_verify=std::move(reality_mldsa65),
                    .encryption=std::move(enc_ctx),
                    .finalmask=has_finalmask ? *config.finalmask : net::finalmask::Config{},
                });
            }
            if (config.transport) {
                if (config.vision) return std::unexpected("HTTPUpgrade/WebSocket cannot be combined with VLESS Vision");
                auto const& options=*config.transport;
                std::vector<httpupgrade::Field> headers;
                headers.reserve(options.headers.size());
                for (auto const& field:options.headers) headers.push_back({field.name,field.value});
                std::string default_host=config.server_name.empty() ? config.host : config.server_name;
                if (options.host.empty()) if (auto ip=platform::parse_ip_address(default_host);ip && ip->size==16)
                    default_host="["+default_host+"]";
                auto compiled=httpupgrade::Profile::client(options.host.empty() ? default_host : options.host,options.path,headers,options.websocket,options.max_early_data,options.early_data_header_name);
                if (!compiled) return std::unexpected("invalid HTTPUpgrade client profile");
                profile.transport.emplace(std::move(*compiled));
            }
            if (has_tls) {
                // Validate the identity and the complete TLS configuration without startup keygen.
                auto validation=profile.validate();
                if (!validation) return std::unexpected(validation.error());
            }
            return profile;
        }
    };
}
