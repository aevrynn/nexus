module tls.raw_server_flight;
import tls.certificate_verify;
import tls.server_hello;
import tls.handshake;
import std;

namespace tls {
    namespace {
        auto u16(std::span<std::uint8_t const> s,std::size_t pos) noexcept -> std::size_t {
            return (std::size_t{s[pos]}<<8)|s[pos+1];
        }
        auto u24(std::span<std::uint8_t const> s,std::size_t pos) noexcept -> std::size_t {
            return (std::size_t{s[pos]}<<16)|(std::size_t{s[pos+1]}<<8)|s[pos+2];
        }
    }

    RawServerFlight::RawServerFlight(HandshakeSecrets&& keys) noexcept
        : keys_(FinishedSecrets{keys.hash,std::move(keys.transcript),std::move(keys.client_traffic)}) {}
    RawServerFlight::RawServerFlight(RawServerFlight&& other) noexcept
        : state_(other.state_),keys_(std::move(other.keys_)),client_auth_(std::move(other.client_auth_)),verified_peer_cert_(std::move(other.verified_peer_cert_)) { other.state_=State::failed; }
    auto RawServerFlight::operator=(RawServerFlight&& other) noexcept -> RawServerFlight& {
        if (this!=&other) { state_=other.state_; keys_=std::move(other.keys_); client_auth_=std::move(other.client_auth_); verified_peer_cert_=std::move(other.verified_peer_cert_); other.state_=State::failed; } return *this;
    }
    auto RawServerFlight::cancel() noexcept -> void { state_=State::failed; keys_.reset(); client_auth_.reset(); verified_peer_cert_.reset(); }
    auto RawServerFlight::fail(RawServerError error) noexcept -> std::unexpected<RawServerError> { cancel(); return std::unexpected(error); }
    auto RawServerFlight::complete() const noexcept -> bool { return state_==State::complete; }
    auto RawServerFlight::awaiting_finished() const noexcept -> bool { return state_==State::awaiting_finished; }
    auto RawServerFlight::awaiting_client_flight() const noexcept -> bool {
        return state_==State::awaiting_certificate || state_==State::awaiting_certificate_verify || state_==State::awaiting_finished;
    }
    auto RawServerFlight::peer_certificate() const noexcept -> VerifiedPeerCertificate const* {
        return state_==State::complete && verified_peer_cert_ ? &*verified_peer_cert_ : nullptr;
    }
    auto RawServerFlight::pending_peer_certificate() const noexcept -> VerifiedPeerCertificate const* {
        return client_auth_ && client_auth_->pending_cert ? &*client_auth_->pending_cert : nullptr;
    }
    auto RawServerFlight::attach_pending_peer_certificate_reservation(memory::Budget::Reservation&& reservation) noexcept -> bool {
        if (!client_auth_ || !client_auth_->pending_cert || client_auth_->pending_cert->budget_reservation) return false;
        client_auth_->pending_cert->budget_reservation = std::move(reservation);
        return true;
    }
    auto RawServerFlight::take_peer_certificate() noexcept -> std::optional<VerifiedPeerCertificate> {
        return state_==State::complete ? std::exchange(verified_peer_cert_,std::nullopt) : std::nullopt;
    }

    auto RawServerFlight::client_certificate(std::span<std::uint8_t const> body) -> std::expected<void,RawServerError> {
        if (state_!=State::awaiting_certificate || !client_auth_ || !keys_)
            return std::unexpected(RawServerError{ServerFlightError::invalid_state});
        state_=State::failed;
        try {
            constexpr auto max_body=ServerCredential::max_certificate_list_size+4;
            if (body.size()<4 || body.size()>max_body)
                return fail({ServerFlightError::invalid_certificate,50});
            if (body[0]!=0) return fail({ServerFlightError::invalid_certificate,47});
            auto const list_len=u24(body,1);
            if (list_len!=body.size()-4) return fail({ServerFlightError::invalid_certificate,50});
            auto wire=HandshakeDecoder::encode(11,body,max_body);
            if (!wire) return fail({ServerFlightError::crypto_error,80});
            if (list_len==0) {
                if (client_auth_->config.mode==ClientCertMode::require)
                    return fail({ServerFlightError::invalid_certificate,116});
                if (!keys_->transcript.append(*wire)) return fail({ServerFlightError::crypto_error,80});
                client_auth_.reset();
                state_=State::awaiting_finished;
                return {};
            }
            std::vector<std::span<std::uint8_t const>> chain;
            for (std::size_t pos=4;pos<body.size();) {
                if (body.size()-pos<5 || chain.size()==16)
                    return fail({ServerFlightError::invalid_certificate,50});
                auto const cert_len=u24(body,pos); pos+=3;
                if (!cert_len || cert_len>body.size()-pos || body.size()-pos-cert_len<2)
                    return fail({ServerFlightError::invalid_certificate,50});
                chain.push_back(body.subspan(pos,cert_len));
                pos+=cert_len;
                auto const ext_len=u16(body,pos); pos+=2;
                if (ext_len>body.size()-pos) return fail({ServerFlightError::invalid_certificate,50});
                if (ext_len!=0) return fail({ServerFlightError::invalid_certificate,110});
            }
            if (chain.empty()) return fail({ServerFlightError::invalid_certificate,50});
            auto const& cfg=client_auth_->config;
            auto const verify_time=cfg.verification_time.value_or(
                std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
            if (cfg.client_ca_anchors) {
                auto trusted=verify_client_certificate_chain(
                    chain,trust_anchor_views(cfg.client_ca_anchors),verify_time,cfg.certificate_pins);
                if (!trusted) {
                    bool const crypto_err=trusted.error()==CertificateTrustError::crypto_error;
                    return fail({crypto_err ? ServerFlightError::crypto_error : ServerFlightError::invalid_certificate,
                        static_cast<std::uint8_t>(crypto_err ? 80 : 42)});
                }
            } else if (!cfg.certificate_pins.empty()) {
                auto pinned=verify_client_certificate_pins(std::span{chain}.first(1),cfg.certificate_pins,verify_time);
                if (!pinned) {
                    bool const crypto_err=pinned.error()==CertificateTrustError::crypto_error;
                    return fail({crypto_err ? ServerFlightError::crypto_error : ServerFlightError::invalid_certificate,
                        static_cast<std::uint8_t>(crypto_err ? 80 : 42)});
                }
            }
            if (cfg.verifier && !cfg.verifier(chain))
                return fail({ServerFlightError::invalid_certificate,42});
            auto info=extract_peer_certificate_info(chain);
            if (!info) {
                bool const crypto_err=info.error()==CertificateTrustError::crypto_error;
                return fail({crypto_err ? ServerFlightError::crypto_error : ServerFlightError::invalid_certificate,
                    static_cast<std::uint8_t>(crypto_err ? 80 : 42)});
            }
            if (!keys_->transcript.append(*wire)) return fail({ServerFlightError::crypto_error,80});
            client_auth_->pending_cert.emplace(std::move(*info));
            state_=State::awaiting_certificate_verify;
            return {};
        } catch (...) { cancel(); throw; }
    }

    auto RawServerFlight::client_certificate_verify(std::span<std::uint8_t const> body) -> std::expected<void,RawServerError> {
        if (state_!=State::awaiting_certificate_verify || !client_auth_ || !client_auth_->pending_cert || !keys_)
            return std::unexpected(RawServerError{ServerFlightError::invalid_state});
        state_=State::failed;
        try {
            if (body.size()<4 || body.size()>65539)
                return fail({ServerFlightError::invalid_signature,50});
            auto wire=HandshakeDecoder::encode(15,body,65539);
            if (!wire) return fail({ServerFlightError::crypto_error,80});
            auto hash=keys_->transcript.snapshot();
            if (!hash) return fail({ServerFlightError::crypto_error,80});
            auto verified=verify_client_certificate_signature(
                client_auth_->pending_cert->leaf_der,keys_->hash,*hash,client_auth_->offered_schemes,*wire);
            if (!verified) {
                bool const crypto_err=verified.error()==CertificateVerifyError::crypto_error;
                return fail({crypto_err ? ServerFlightError::crypto_error : ServerFlightError::invalid_signature,
                    static_cast<std::uint8_t>(crypto_err ? 80 : 51)});
            }
            if (!keys_->transcript.append(*wire)) return fail({ServerFlightError::crypto_error,80});
            state_=State::awaiting_finished;
            return {};
        } catch (...) { cancel(); throw; }
    }
}
