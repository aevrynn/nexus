export module tls.raw_server_flight;
export import tls.server_keys;
export import tls.server_credential;
export import tls.flight_types;
export import tls.handshake_policy;
export import tls.mtls;
import tls.server_hello;
import tls.handshake;
import std;

export namespace tls {
    class RawServerFlight {
        enum class State { awaiting_certificate,awaiting_certificate_verify,awaiting_finished,complete,failed } state_=State::awaiting_finished;
        struct FinishedSecrets { crypto::Hash hash; Transcript transcript; Secret client; };
        struct ClientAuthState {
            ServerClientAuthConfig config;
            std::vector<std::uint16_t> offered_schemes;
            std::optional<VerifiedPeerCertificate> pending_cert;
        };
        std::optional<FinishedSecrets> keys_;
        std::unique_ptr<ClientAuthState> client_auth_;
        std::optional<VerifiedPeerCertificate> verified_peer_cert_;
        explicit RawServerFlight(HandshakeSecrets&& keys) noexcept;
        auto fail(RawServerError error) noexcept -> std::unexpected<RawServerError>;
        auto client_certificate(std::span<std::uint8_t const> body) -> std::expected<void,RawServerError>;
        auto client_certificate_verify(std::span<std::uint8_t const> body) -> std::expected<void,RawServerError>;
    public:
        RawServerFlight(RawServerFlight const&)=delete;
        auto operator=(RawServerFlight const&) -> RawServerFlight& = delete;
        RawServerFlight(RawServerFlight&&) noexcept;
        auto operator=(RawServerFlight&&) noexcept -> RawServerFlight&;
        // Caller must send raw ServerHello at Initial level before consuming
        // these keys; this builder drops that no-longer-needed byte storage.
        template<class... Recovery>
        [[nodiscard]] auto client_finished(std::span<std::uint8_t const> message,Recovery&... recovery) -> std::expected<void,RawServerError> {
            if (!awaiting_finished()) return std::unexpected(RawServerError{ServerFlightError::invalid_state});
            if (message.size()<4 || ((std::size_t{message[1]}<<16)|(std::size_t{message[2]}<<8)|message[3])!=message.size()-4)
                return fail({ServerFlightError::invalid_finished,50});
            return client_finished(message[0],message.subspan(4),recovery...);
        }
        template<class... Recovery>
        [[nodiscard]] auto client_message(std::uint8_t type,std::span<std::uint8_t const> body,Recovery&... recovery) -> std::expected<void,RawServerError> {
            if (state_==State::awaiting_certificate) {
                if (type!=11) return fail({ServerFlightError::invalid_certificate,10});
                return client_certificate(body);
            }
            if (state_==State::awaiting_certificate_verify) {
                if (type!=15) return fail({ServerFlightError::invalid_signature,10});
                return client_certificate_verify(body);
            }
            if (state_==State::awaiting_finished) return client_finished(type,body,recovery...);
            return std::unexpected(RawServerError{ServerFlightError::invalid_state});
        }
        auto cancel() noexcept -> void;
        [[nodiscard]] auto complete() const noexcept -> bool;
        [[nodiscard]] auto awaiting_finished() const noexcept -> bool;
        [[nodiscard]] auto awaiting_client_flight() const noexcept -> bool;
        [[nodiscard]] auto peer_certificate() const noexcept -> VerifiedPeerCertificate const*;
        [[nodiscard]] auto pending_peer_certificate() const noexcept -> VerifiedPeerCertificate const*;
        [[nodiscard]] auto attach_pending_peer_certificate_reservation(memory::Budget::Reservation&& reservation) noexcept -> bool;
        [[nodiscard]] auto take_peer_certificate() noexcept -> std::optional<VerifiedPeerCertificate>;

        template<class... Recovery>
        static inline auto create(ServerHandshakeSecrets&& input,ServerCredential const& credential,std::array<crypto::Bytes,4>& messages,std::optional<TrafficSecrets>& output_secrets,std::span<std::uint8_t const> selected_alpn={},
        std::optional<std::span<std::uint8_t const>> quic_parameters={},Recovery&... recovery) -> std::expected<RawServerFlight,RawServerError>{
            return create_with_ech_retry(std::move(input),credential,messages,output_secrets,selected_alpn,quic_parameters,{},recovery...);
        }
        template<class... Recovery>
        static inline auto create_with_ech_retry(ServerHandshakeSecrets&& input,ServerCredential const& credential,std::array<crypto::Bytes,4>& messages,std::optional<TrafficSecrets>& output_secrets,std::span<std::uint8_t const> selected_alpn,
        std::optional<std::span<std::uint8_t const>> quic_parameters,std::span<std::uint8_t const> ech_retry_configs,Recovery&... recovery) -> std::expected<RawServerFlight,RawServerError>{
            std::array<crypto::Bytes,5> full_messages;
            auto flight=create_with_client_auth(std::move(input),credential,full_messages,output_secrets,selected_alpn,quic_parameters,ech_retry_configs,nullptr,recovery...);
            if (!flight) return std::unexpected(flight.error());
            messages[0]=std::move(full_messages[0]);
            messages[1]=std::move(full_messages[2]);
            messages[2]=std::move(full_messages[3]);
            messages[3]=std::move(full_messages[4]);
            return flight;
        }
        template<class... Recovery>
        static inline auto create_with_client_auth(ServerHandshakeSecrets&& input,ServerCredential const& credential,std::array<crypto::Bytes,5>& messages,std::optional<TrafficSecrets>& output_secrets,std::span<std::uint8_t const> selected_alpn,
        std::optional<std::span<std::uint8_t const>> quic_parameters,std::span<std::uint8_t const> ech_retry_configs,ServerClientAuthConfig const* client_auth,Recovery&... recovery) -> std::expected<RawServerFlight,RawServerError>{
        using Policy=RecoveryPolicy<Recovery...>;
        bool const resumed=[&]() __attribute__((always_inline)) { if constexpr(Policy::enabled) return recovery_policy(recovery...).selected(); else return false; }();
        bool const request_client_cert=!resumed && client_auth && client_auth->enabled();
        if (client_auth && client_auth->enabled()) {
            if (!client_auth->valid()) return std::unexpected(RawServerError{ServerFlightError::invalid_credential});
            if (resumed && client_auth->mode==ClientCertMode::require)
                return std::unexpected(RawServerError{ServerFlightError::invalid_state});
        }
        auto raw=std::move(input); auto& keys=raw.secrets; auto cert=credential.certificate();
        constexpr auto list_limit=ServerCredential::max_certificate_list_size;
        if (!resumed && (!std::ranges::contains(credential.signature_schemes(),raw.signature_scheme) || cert.empty() || cert.size()>list_limit-5))
            return std::unexpected(RawServerError{ServerFlightError::invalid_credential});
        if (raw.server_hello.size()<4 || raw.server_hello[0]!=2 ||
            ((std::size_t{raw.server_hello[1]}<<16)|(std::size_t{raw.server_hello[2]}<<8)|raw.server_hello[3])!=raw.server_hello.size()-4)
            return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        {
            auto hello=ServerHello::parse(std::span(raw.server_hello).subspan(4));
            if (!hello || hello->cipher_suite!=keys.cipher_suite || !cipher_spec(keys.cipher_suite)) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        }
        crypto::Bytes{}.swap(raw.server_hello);
        auto extensions=encode_encrypted_extensions(selected_alpn,quic_parameters,ech_retry_configs);
        if (!extensions) return std::unexpected(RawServerError{ServerFlightError::invalid_state,static_cast<std::uint8_t>(extensions.error()==HandshakePolicyError::invalid_alpn ? 120 : 80)});
        if (!keys.transcript.append(*extensions)) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        std::vector<std::uint16_t> offered_client_schemes;
        crypto::Bytes{}.swap(messages[1]);
        if (request_client_cert) {
            auto schemes=client_auth->signature_algorithms.empty()
                ? default_client_signature_schemes() : std::span<std::uint16_t const>(client_auth->signature_algorithms);
            offered_client_schemes.assign(schemes.begin(),schemes.end());
            std::vector<crypto::Bytes> ca_dns;
            if (!client_auth->certificate_authorities.empty()) ca_dns=client_auth->certificate_authorities;
            else if (client_auth->advertise_ca_names) ca_dns=extract_ca_subject_dns(client_auth->client_ca_anchors);
            auto cert_req=encode_tls13_certificate_request(offered_client_schemes,ca_dns);
            if (!cert_req) return std::unexpected(RawServerError{ServerFlightError::invalid_credential});
            if (!keys.transcript.append(*cert_req)) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
            messages[1]=std::move(*cert_req);
        }
        if (!resumed) {
            std::size_t list_size=cert.size()+5;
            for (auto const& intermediate:credential.chain()) {
                if (intermediate.empty() || intermediate.size()>list_limit-5 || list_size>list_limit-intermediate.size()-5)
                    return std::unexpected(RawServerError{ServerFlightError::invalid_credential});
                list_size+=intermediate.size()+5;
            }
            auto put24=[](crypto::Bytes& out,std::size_t n) { out.push_back(static_cast<std::uint8_t>(n>>16)); out.push_back(static_cast<std::uint8_t>(n>>8)); out.push_back(static_cast<std::uint8_t>(n)); };
            crypto::Bytes body; body.reserve(list_size+4); body.push_back(0); put24(body,list_size);
            auto append_cert=[&](std::span<std::uint8_t const> value) { put24(body,value.size()); body.insert(body.end(),value.begin(),value.end()); body.insert(body.end(),{0,0}); };
            append_cert(cert); for (auto const& intermediate:credential.chain()) append_cert(intermediate);
            auto certificate=HandshakeDecoder::encode(11,body,1048580); if (!certificate) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
            crypto::Bytes{}.swap(body);
            if (!keys.transcript.append(*certificate)) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
            auto hash=keys.transcript.snapshot(); if (!hash) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
            auto signature=credential.sign(raw.signature_scheme,keys.hash,*hash); if (!signature || !keys.transcript.append(*signature)) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
            messages[2]=std::move(*certificate);messages[3]=std::move(*signature);
        } else {
            crypto::Bytes{}.swap(messages[2]);crypto::Bytes{}.swap(messages[3]);
        }
        auto hash=keys.transcript.snapshot(); if (!hash) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        auto verify=finished_verify_data(keys.hash,keys.server_traffic.view(),*hash); if (!verify) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        auto finished=HandshakeDecoder::encode(20,verify->view()); if (!finished || !keys.transcript.append(*finished)) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        auto transcript_hash=keys.transcript.snapshot(); if (!transcript_hash) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        auto application=application_traffic_secrets(keys.cipher_suite,keys.hash,keys.handshake_secret.view(),*transcript_hash,recovery...);
        if (!application) return std::unexpected(RawServerError{ServerFlightError::crypto_error});
        messages[0]=std::move(*extensions);messages[4]=std::move(*finished);
        output_secrets.emplace(std::move(*application));
        RawServerFlight flight(std::move(keys));
        if (request_client_cert) {
            flight.client_auth_=std::make_unique<ClientAuthState>(ClientAuthState{*client_auth,std::move(offered_client_schemes),std::nullopt});
            flight.state_=State::awaiting_certificate;
        }
        return flight;
        }
        template<class... Recovery>
        inline auto client_finished(std::uint8_t type,std::span<std::uint8_t const> body,Recovery&... recovery) -> std::expected<void,RawServerError>{
        using Policy=RecoveryPolicy<Recovery...>;
        if (state_!=State::awaiting_finished) return std::unexpected(RawServerError{ServerFlightError::invalid_state});
        state_=State::failed;
        try {
            auto size=keys_->hash==crypto::Hash::sha256 ? 32u : 48u;
            if (type!=20 || body.size()!=size) return fail({ServerFlightError::invalid_finished,50});
            auto hash=keys_->transcript.snapshot(); if (!hash) return fail({ServerFlightError::crypto_error});
            auto verify=finished_verify_data(keys_->hash,keys_->client.view(),*hash);
            if (!verify) return fail({ServerFlightError::crypto_error});
            if (!crypto::constant_time_equal(verify->view(),body)) return fail({ServerFlightError::invalid_finished,51});
            if constexpr(Policy::enabled) {
                auto message=HandshakeDecoder::encode(type,body);if (!message || !keys_->transcript.append(*message)) return fail({ServerFlightError::crypto_error});
                auto complete=keys_->transcript.snapshot();if (!complete)return fail({ServerFlightError::crypto_error});
                auto retained=recovery_policy(recovery...).client_finished(*complete);if (!retained)return fail({ServerFlightError::crypto_error});
            }
            if (client_auth_ && client_auth_->pending_cert) verified_peer_cert_=std::move(client_auth_->pending_cert);
            client_auth_.reset();
            keys_.reset(); state_=State::complete; return {};
        } catch (...) { cancel(); throw; }
        }
    };
}
