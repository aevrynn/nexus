module tls.client_auth;
import tls.certificate_verify;
import std;

namespace tls {
    namespace {
        auto u16(std::span<std::uint8_t const> bytes,std::size_t offset) noexcept -> std::size_t {
            return (std::size_t{bytes[offset]}<<8)|bytes[offset+1];
        }

        auto valid_certificate_extensions(std::span<std::uint8_t const> extensions,bool status,bool sct,
            bool allow_dc,std::span<std::uint8_t const>& out_dc) noexcept -> bool {
            while (!extensions.empty()) {
                if (extensions.size()<4) return false;
                auto type=u16(extensions,0);
                auto length=u16(extensions,2);
                extensions=extensions.subspan(4);
                if (length>extensions.size()) return false;
                auto data=extensions.first(length);
                switch (type) {
                case 5:
                    if (!status || data.size()<5 || data[0]!=1 ||
                        ((std::size_t{data[1]}<<16)|(std::size_t{data[2]}<<8)|data[3])!=data.size()-4) return false;
                    status=false;
                    break;
                case 18:
                    if (!sct || data.size()<5 || u16(data,0)!=data.size()-2) return false;
                    for (data=data.subspan(2);!data.empty();) {
                        if (data.size()<3) return false;
                        auto entry=u16(data,0);
                        if (!entry || entry>data.size()-2) return false;
                        data=data.subspan(2+entry);
                    }
                    sct=false;
                    break;
                case 34:
                    if (!allow_dc || data.size()<14) return false;
                    out_dc=data;
                    allow_dc=false;
                    break;
                default:
                    return false;
                }
                extensions=extensions.subspan(length);
            }
            return true;
        }
    }
    ClientAuth::ClientAuth(crypto::Hash hash,Transcript&& transcript,Secret&& client,Secret&& server,
        bool status_requested,bool sct_requested,std::vector<std::uint16_t> dc_offered) noexcept
        : hash_(hash),transcript_(std::move(transcript)),client_traffic_(std::move(client)),server_traffic_(std::move(server)),
          dc_offered_(std::move(dc_offered)),status_requested_(status_requested),sct_requested_(sct_requested) {}
    auto ClientAuth::resumed(crypto::Hash hash,Transcript&& transcript,Secret&& client,Secret&& server) noexcept -> ClientAuth {
        ClientAuth result(hash,std::move(transcript),std::move(client),std::move(server));
        result.finished_.emplace(hash,std::move(result.transcript_),std::move(result.client_traffic_),std::move(result.server_traffic_));
        result.state_=State::finished;return result;
    }
    ClientAuth::ClientAuth(ClientAuth&& o) noexcept
        : state_(o.state_), hash_(o.hash_), transcript_(std::move(o.transcript_)), client_traffic_(std::move(o.client_traffic_)),
          server_traffic_(std::move(o.server_traffic_)), leaf_(std::move(o.leaf_)), dc_offered_(std::move(o.dc_offered_)),
          pending_dc_extension_(std::move(o.pending_dc_extension_)), dc_verify_time_(o.dc_verify_time_),
          status_requested_(o.status_requested_),sct_requested_(o.sct_requested_),certificate_request_seen_(o.certificate_request_seen_),finished_(std::move(o.finished_)) { o.state_=State::failed; }
    auto ClientAuth::operator=(ClientAuth&& o) noexcept -> ClientAuth& {
        if (this!=&o) { state_=o.state_; hash_=o.hash_; transcript_=std::move(o.transcript_); client_traffic_=std::move(o.client_traffic_);
            server_traffic_=std::move(o.server_traffic_); leaf_=std::move(o.leaf_); dc_offered_=std::move(o.dc_offered_);
            pending_dc_extension_=std::move(o.pending_dc_extension_); dc_verify_time_=o.dc_verify_time_;
            status_requested_=o.status_requested_;sct_requested_=o.sct_requested_; certificate_request_seen_=o.certificate_request_seen_; finished_=std::move(o.finished_); o.state_=State::failed; }
        return *this;
    }
    auto ClientAuth::certificate_request(std::span<std::uint8_t const> m) -> std::expected<void,ClientAuthError> {
        if (state_!=State::certificate || certificate_request_seen_) return std::unexpected(ClientAuthError::invalid_state);
        if (m.size()<7 || m[0]!=13) { state_=State::failed; return std::unexpected(ClientAuthError::malformed_certificate); }
        if (!transcript_.append(m)) { state_=State::failed; return std::unexpected(ClientAuthError::crypto_error); }
        certificate_request_seen_=true;
        return {};
    }
    auto ClientAuth::certificate(std::span<std::uint8_t const> m, std::span<std::span<std::uint8_t const> const> anchors,
        PeerNameKind kind, std::span<std::uint8_t const> name, std::int64_t time) -> std::expected<void,ClientAuthError> {
        dc_verify_time_ = time;
        try {
            return certificate_with(m,[&](std::span<std::span<std::uint8_t const> const> chain) {
                return verify_server_certificate_chain(chain,anchors,kind,name,time);
            });
        } catch (...) { state_=State::failed; throw; }
    }
    auto ClientAuth::certificate(std::span<std::uint8_t const> m,CertificateVerifier const& verifier,
        std::span<std::uint8_t const> transcript_wire) -> std::expected<void,ClientAuthError> {
        auto chain=certificate_chain(m); if (!chain) return std::unexpected(chain.error());
        if (!verifier || !verifier(*chain)) return std::unexpected(ClientAuthError::untrusted_certificate);
        return accept_certificate(transcript_wire.empty() ? m : transcript_wire,*chain);
    }
    auto ClientAuth::certificate_chain(std::span<std::uint8_t const> m) -> std::expected<std::vector<std::span<std::uint8_t const>>,ClientAuthError> {
        if (state_!=State::certificate) return std::unexpected(ClientAuthError::invalid_state);
        state_=State::failed;
        if (m.size()<8 || m.size()>4194304 || m[0]!=11 || m[4]!=0) return std::unexpected(ClientAuthError::malformed_certificate);
        auto u24=[&](std::size_t p){ return (std::size_t{m[p]}<<16)|(std::size_t{m[p+1]}<<8)|m[p+2]; };
        if (u24(1)!=m.size()-4 || u24(5)!=m.size()-8) return std::unexpected(ClientAuthError::malformed_certificate);
        std::vector<std::span<std::uint8_t const>> chain;
        pending_dc_extension_.clear();
        std::span<std::uint8_t const> leaf_dc{};
        for (std::size_t p=8; p<m.size();) {
            if (m.size()-p<5 || chain.size()==16) return std::unexpected(ClientAuthError::malformed_certificate);
            auto len=u24(p); p+=3;
            if (!len || len>m.size()-p || m.size()-p-len<2) return std::unexpected(ClientAuthError::malformed_certificate);
            chain.push_back(m.subspan(p,len)); p+=len;
            auto extensions=u16(m,p);
            p+=2;
            std::span<std::uint8_t const> entry_dc{};
            bool const allow_dc = (chain.size() == 1) && !dc_offered_.empty();
            if (extensions>m.size()-p || !valid_certificate_extensions(m.subspan(p,extensions),status_requested_,sct_requested_,allow_dc,entry_dc))
                return std::unexpected(ClientAuthError::malformed_certificate);
            if (!entry_dc.empty()) leaf_dc = entry_dc;
            p+=extensions;
        }
        if (chain.empty()) return std::unexpected(ClientAuthError::malformed_certificate);
        if (!leaf_dc.empty()) pending_dc_extension_.assign(leaf_dc.begin(), leaf_dc.end());
        return chain;
    }
    auto ClientAuth::accept_certificate(std::span<std::uint8_t const> m,std::span<std::span<std::uint8_t const> const> chain) -> std::expected<void,ClientAuthError> {
        leaf_.assign(chain[0].begin(),chain[0].end());
        if (!transcript_.append(m)) return std::unexpected(ClientAuthError::crypto_error);
        state_=State::signature; return {};
    }
    auto ClientAuth::certificate_verify(std::span<std::uint8_t const> m, std::span<std::uint16_t const> offered) -> std::expected<void,ClientAuthError> {
        if (state_!=State::signature) return std::unexpected(ClientAuthError::invalid_state);
        state_=State::failed;
        auto hash=transcript_.snapshot(); if (!hash) return std::unexpected(ClientAuthError::crypto_error);
        std::expected<void,CertificateVerifyError> verified;
        if (!pending_dc_extension_.empty()) {
            auto const now = dc_verify_time_.value_or(
                std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
            auto dc = verify_server_delegated_credential(leaf_, pending_dc_extension_, dc_offered_, offered, now);
            if (!dc) return std::unexpected(dc.error()==CertificateVerifyError::crypto_error ? ClientAuthError::crypto_error : ClientAuthError::invalid_signature);
            verified = verify_server_spki_certificate_signature(dc->spki_der, hash_, *hash, dc->expected_cert_verify_algorithm, m);
        } else {
            verified = verify_server_certificate_signature(leaf_,hash_,*hash,offered,m);
        }
        if (!verified) return std::unexpected(verified.error()==CertificateVerifyError::crypto_error ? ClientAuthError::crypto_error : ClientAuthError::invalid_signature);
        if (!transcript_.append(m)) return std::unexpected(ClientAuthError::crypto_error);
        finished_.emplace(hash_,std::move(transcript_),std::move(client_traffic_),std::move(server_traffic_));
        leaf_.clear(); pending_dc_extension_.clear(); state_=State::finished; return {};
    }
    auto ClientAuth::server_finished(std::span<std::uint8_t const> m) -> std::expected<void,ClientAuthError> {
        if (state_!=State::finished) return std::unexpected(ClientAuthError::invalid_state);
        state_=State::failed;
        auto verified=finished_->verify_server(m);
        if (!verified) return std::unexpected(verified.error()==FinishedError::crypto_error ? ClientAuthError::crypto_error : ClientAuthError::invalid_finished);
        state_=State::client_finished; return {};
    }
    auto ClientAuth::server_finished_hash() const -> std::expected<crypto::Bytes,ClientAuthError> {
        if (state_!=State::client_finished) return std::unexpected(ClientAuthError::invalid_state);
        auto hash=finished_->transcript_hash(); if (!hash) return std::unexpected(ClientAuthError::crypto_error);
        return std::move(*hash);
    }
    auto ClientAuth::transcript_hash() const -> std::expected<crypto::Bytes,ClientAuthError> {
        return server_finished_hash();
    }
    auto ClientAuth::append_client_message(std::span<std::uint8_t const> message) -> std::expected<void,ClientAuthError> {
        if (state_!=State::client_finished) return std::unexpected(ClientAuthError::invalid_state);
        auto appended=finished_->append_client_message(message);
        if (!appended) { state_=State::failed; return std::unexpected(ClientAuthError::crypto_error); }
        return {};
    }
    auto ClientAuth::client_finished(std::span<std::uint8_t const> preceding) -> std::expected<crypto::Bytes,ClientAuthError> {
        if (state_!=State::client_finished) return std::unexpected(ClientAuthError::invalid_state);
        state_=State::failed; auto m=finished_->make_client(preceding); if (!m) return std::unexpected(ClientAuthError::crypto_error);
        state_=State::complete; return std::move(*m);
    }
    auto ClientAuth::completed_transcript_hash() const -> std::expected<crypto::Bytes,ClientAuthError> {
        if (state_!=State::complete || !finished_) return std::unexpected(ClientAuthError::invalid_state);
        auto hash=finished_->transcript_hash();if (!hash) return std::unexpected(ClientAuthError::crypto_error);return std::move(*hash);
    }
}
