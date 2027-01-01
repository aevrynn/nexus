export module tls.server_flight;
export import tls.server_keys;
export import tls.server_credential;
export import tls.client_flight;
export import tls.raw_server_flight;
import tls.handshake;
import tls.server_hello;
import tls.traffic_records;
import std;
export namespace tls {
    // Leaf and configured chain, no client authentication or retry. The caller owns transport framing.
    class ServerFlight {
        // Declared before raw_ and decoder_ so allocations free before budget release.
        std::shared_ptr<memory::Budget> budget_;
        RawServerFlight raw_;
        std::optional<RecordLayer> read_;
        std::optional<ApplicationRecords> application_;
        std::vector<crypto::Bytes> records_;
        std::optional<HandshakeDecoder> decoder_;
        bool client_auth_enabled_=false;
        std::array<std::uint8_t,32> alert_record_{};
        std::uint8_t alert_record_len_=0;
        ServerFlight(RawServerFlight&& raw,RecordLayer&& read,ApplicationRecords&& application,std::vector<crypto::Bytes>&& records) noexcept;
    public:
        [[nodiscard]] auto retain_application_key_reservation(memory::Budget::Reservation&& reservation) noexcept -> bool {
            return application_ && application_->retain_key_reservation(std::move(reservation));
        }
        // Decryption output, one decoded body and message, plus SHA-384
        // transcript snapshot, Finished key, HMAC and the 18-byte HKDF label.
        // Container capacity and crypto-library internals are excluded.
        static constexpr std::size_t finished_temporary_charge=16640+48+sizeof(HandshakeMessage)+3*48+18;
        static constexpr std::size_t finished_decoder_charge=52;
        ServerFlight(ServerFlight const&)=delete;
        auto operator=(ServerFlight const&) -> ServerFlight& = delete;
        ServerFlight(ServerFlight&&) noexcept;
        auto operator=(ServerFlight&&) noexcept -> ServerFlight&;
        // Produces encrypted handshake records after ServerHello; transport must send them in order.
        // A nonempty ALPN must have been validated against the client offer by the caller.
        [[nodiscard]] auto records() const noexcept -> std::span<crypto::Bytes const> { return records_; }
        // Release only after the complete record has been sent; indices remain stable.
        auto release_record(std::size_t index) noexcept -> void;
        // After every record has been written, release the index allocation too.
        auto release_records() noexcept -> void;
        // One authenticated handshake record; true only after the complete client Finished.
        // An exception while processing input invalidates the flight.
        [[nodiscard]] auto peer_certificate() const noexcept -> VerifiedPeerCertificate const* { return raw_.peer_certificate(); }
        [[nodiscard]] auto take_peer_certificate() noexcept -> std::optional<VerifiedPeerCertificate> {
            return raw_.take_peer_certificate();
        }
        [[nodiscard]] auto take_alert_record() noexcept -> std::pair<std::array<std::uint8_t,32>,std::uint8_t> {
            auto len=std::exchange(alert_record_len_,0);
            return {alert_record_,len};
        }
        [[nodiscard]] auto take_application_records() -> std::expected<ApplicationRecords,ServerFlightError>;
        template<class... Recovery>
        static inline auto create(ServerHandshakeKeys&& input,ServerCredential const& credential,std::span<std::uint8_t const> selected_alpn={},Recovery&... recovery) -> std::expected<ServerFlight,ServerFlightError>{
            return create_with_client_auth(std::move(input),credential,selected_alpn,{},nullptr,recovery...);
        }
        template<class... Recovery>
        static inline auto create_with_ech_retry(ServerHandshakeKeys&& input,ServerCredential const& credential,std::span<std::uint8_t const> selected_alpn,std::span<std::uint8_t const> ech_retry_configs,Recovery&... recovery) -> std::expected<ServerFlight,ServerFlightError>{
            return create_with_client_auth(std::move(input),credential,selected_alpn,ech_retry_configs,nullptr,recovery...);
        }
        template<class... Recovery>
        static inline auto create_with_client_auth(ServerHandshakeKeys&& input,ServerCredential const& credential,std::span<std::uint8_t const> selected_alpn,std::span<std::uint8_t const> ech_retry_configs,ServerClientAuthConfig const* client_auth,Recovery&... recovery) -> std::expected<ServerFlight,ServerFlightError>{
            return create_with_client_auth_budget(std::move(input),credential,selected_alpn,ech_retry_configs,client_auth,{},recovery...);
        }
        template<class... Recovery>
        static inline auto create_with_client_auth_budget(ServerHandshakeKeys&& input,ServerCredential const& credential,std::span<std::uint8_t const> selected_alpn,std::span<std::uint8_t const> ech_retry_configs,ServerClientAuthConfig const* client_auth,std::shared_ptr<memory::Budget> budget,Recovery&... recovery) -> std::expected<ServerFlight,ServerFlightError>{
        using Policy=RecoveryPolicy<Recovery...>;
        auto keys=std::move(input);
        if (keys.server_hello.size()<4) return std::unexpected(ServerFlightError::crypto_error);
        std::uint16_t suite=0;
        {
            auto hello=ServerHello::parse(std::span(keys.server_hello).subspan(4));
            if (!hello) return std::unexpected(ServerFlightError::crypto_error);
            suite=hello->cipher_suite;
        }
        std::array<crypto::Bytes,5> messages;
        std::optional<TrafficSecrets> secrets;
        auto raw=RawServerFlight::create_with_client_auth(ServerHandshakeSecrets{std::move(keys.server_hello),keys.signature_scheme,
            HandshakeSecrets{suite,keys.hash,std::move(keys.transcript),std::move(keys.handshake_secret),std::move(keys.client_traffic),std::move(keys.server_traffic)}},credential,messages,secrets,selected_alpn,{},ech_retry_configs,client_auth,recovery...);
        if (!raw) return std::unexpected(raw.error().kind);
        auto spec=cipher_spec(secrets->cipher_suite);
        auto layers=traffic_records(secrets->cipher_suite,secrets->client.view(),secrets->server.view(),true);
        if (!spec || !layers) return std::unexpected(ServerFlightError::crypto_error);
        ApplicationRecords application(std::move(layers->write),std::move(layers->read),16385,16385,secrets->hash,spec->algorithm,spec->key_bytes,
            std::move(secrets->server),std::move(secrets->client),ApplicationRole::server);
        std::size_t total=0;
        for (auto const& message:messages) total+=message.size();
        std::vector<crypto::Bytes> records; records.reserve((total+16383)/16384);
        std::array<std::uint8_t,16384> fragment{}; std::size_t used=0;
        for (std::size_t index=0;index<messages.size();++index) {
            auto bytes=std::span<std::uint8_t const>(messages[index]);
            while (!bytes.empty()) {
                auto count=std::min(fragment.size()-used,bytes.size());
                std::copy_n(bytes.begin(),count,fragment.begin()+used); used+=count; bytes=bytes.subspan(count);
                if (used==fragment.size()) {
                    auto record=keys.write.seal(ContentType::handshake,fragment);
                    if (!record) return std::unexpected(ServerFlightError::crypto_error);
                    records.push_back(std::move(*record)); used=0;
                }
            }
            crypto::Bytes{}.swap(messages[index]);
        }
        if (used) {
            auto record=keys.write.seal(ContentType::handshake,std::span(fragment).first(used));
            if (!record) return std::unexpected(ServerFlightError::crypto_error);
            records.push_back(std::move(*record));
        }
        bool const mtls_active=raw->awaiting_client_flight() && !raw->awaiting_finished();
        auto decoder=HandshakeDecoder::create(mtls_active ? ServerCredential::max_certificate_list_size+4 : 48,
            mtls_active ? budget : std::shared_ptr<memory::Budget>{});
        if (!decoder) return std::unexpected(decoder.error()==HandshakeError::budget_exceeded ? ServerFlightError::budget_exceeded : ServerFlightError::crypto_error);
        ServerFlight flight(std::move(*raw),std::move(keys.read),std::move(application),std::move(records));
        flight.decoder_.emplace(std::move(*decoder));
        flight.client_auth_enabled_=mtls_active;
        if (mtls_active) {
            flight.budget_=std::move(budget);
        }
        return flight;
        }
        template<class... Recovery>
        inline auto client_finished(std::span<std::uint8_t const> record,Recovery&... recovery) -> std::expected<bool,ServerFlightError>{
        using Policy=RecoveryPolicy<Recovery...>;
        if (!raw_.awaiting_client_flight()) return std::unexpected(ServerFlightError::invalid_state);
        std::vector<HandshakeMessage> decoded;
        auto fail=[this,&decoded](ServerFlightError error) -> std::unexpected<ServerFlightError> {
            decoded.clear(); decoded.shrink_to_fit();
            raw_.cancel(); read_.reset(); decoder_.reset(); application_.reset(); return std::unexpected(error);
        };
        try {
            auto plain=read_->open(record);
            if (!plain) return fail(plain.error()==RecordError::crypto_error ? ServerFlightError::crypto_error : ServerFlightError::invalid_finished);
            if (plain->type!=ContentType::handshake || plain->content.empty()) return fail(ServerFlightError::invalid_finished);
            std::size_t const max_msgs=client_auth_enabled_ ? 3u : 1u;
            auto messages=decoder_->feed(plain->content,max_msgs);
            if (!messages || messages->size()>max_msgs)
                return fail((!messages && messages.error()==HandshakeError::budget_exceeded) ? ServerFlightError::budget_exceeded : ServerFlightError::invalid_finished);
            decoded=std::move(*messages);
            struct ReleaseOutput {
                std::optional<HandshakeDecoder>& dec;
                std::vector<HandshakeMessage>& msgs;
                ~ReleaseOutput() { msgs.clear(); msgs.shrink_to_fit(); if (dec) dec->release_output_budget(); }
            } release_out{decoder_,decoded};
            if (decoded.empty()) return false;
            for (std::size_t i=0;i<decoded.size();++i) {
                auto const& message=decoded[i];
                std::optional<memory::Budget::Reservation> scratch_res;
                std::optional<memory::Budget::Reservation> cert_res;
                if (client_auth_enabled_ && budget_) {
                    if (message.type==11) {
                        scratch_res=memory::Budget::reserve(budget_,message.body.size()+4+message.body.size());
                        if (!scratch_res) return fail(ServerFlightError::budget_exceeded);
                        if (message.body.size()>4) {
                            cert_res=memory::Budget::reserve(budget_,3*message.body.size()+512);
                            if (!cert_res) return fail(ServerFlightError::budget_exceeded);
                        }
                    } else if (message.type==15) {
                        scratch_res=memory::Budget::reserve(budget_,message.body.size()+4);
                        if (!scratch_res) return fail(ServerFlightError::budget_exceeded);
                    }
                }
                auto result=raw_.client_message(message.type,message.body,recovery...);
                if (!result) {
                    if (client_auth_enabled_ && application_ && result.error().kind!=ServerFlightError::crypto_error) {
                        if (auto sealed=application_->fatal_alert(result.error().alert); sealed && sealed->size()<=alert_record_.size()) {
                            std::ranges::copy(*sealed,alert_record_.begin());
                            alert_record_len_=static_cast<std::uint8_t>(sealed->size());
                        }
                    }
                    return fail(result.error().kind);
                }
                scratch_res.reset();
                if (cert_res) {
                    if (auto const* pc=raw_.pending_peer_certificate()) {
                        auto actual=peer_certificate_charge(*pc);
                        if (actual==0) cert_res.reset();
                        else if (actual>cert_res->size()) return fail(ServerFlightError::budget_exceeded);
                        else {
                            (void)cert_res->shrink(actual);
                            (void)raw_.attach_pending_peer_certificate_reservation(std::move(*cert_res));
                            cert_res.reset();
                        }
                    } else {
                        cert_res.reset();
                    }
                }
                if (raw_.complete()) {
                    if (i+1!=decoded.size() || decoder_->pending_bytes()) return fail(ServerFlightError::invalid_finished);
                    decoded.clear(); decoded.shrink_to_fit();
                    read_.reset(); decoder_.reset(); return true;
                }
            }
            return false;
        } catch (...) { (void)fail(ServerFlightError::crypto_error); throw; }
        }
    };
}
