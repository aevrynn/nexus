export module plugin.tailscale.derp_handshake;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.derp_messages;
import plugin.tailscale.derp_info;
import plugin.sdk.box;

export namespace tailscale::derp {
    using HandshakeClock=std::chrono::steady_clock;
    enum class HandshakeState { server_key,server_info,ready,failed,closed };
    enum class HandshakeError { state,closed,timeout,server_identity,protocol,authentication,backend,info };
    namespace detail {
        struct ClearPlaintext {
            std::array<std::uint8_t,max_info_plaintext>& bytes;
            ~ClearPlaintext() { crypto::cleanse(bytes); }
        };
    }
    // Supports both statically pinned DERP relays (trusted_server set) and
    // TLS-authenticated dynamic DERPMap relays (trusted_server == std::nullopt),
    // where the TLS layer authenticates the relay host/cert before FrameServerKey.
    class ClientHandshake {
        crypto::X25519Private const& local_;
        std::optional<Key> trusted_server_;
        std::optional<Key> server_key_;
        DerpLogin login_;
        std::optional<box::SharedKey> shared_;
        std::optional<ServerSettings> settings_;
        struct Attempt {
            ClientHandshake& owner;
            bool completed=false;
            ~Attempt() { if (!completed) owner.fail(); }
        };
        auto fail() noexcept -> void {
            shared_.reset();settings_.reset();server_key_.reset();
            login_.state=static_cast<std::uint8_t>(HandshakeState::failed);
        }
        auto transition(int event,Frame frame,HandshakeClock::time_point now) noexcept -> std::optional<HandshakeError> {

            auto status=::tailscale::wire::derp_login(&login_,event,now.time_since_epoch().count(),
                static_cast<std::uint8_t>(frame.type),frame.payload.data(),frame.payload.size(),
                trusted_server_ ? trusted_server_->data() : nullptr);
            switch (status) {
            case 0: return {};
            case wire_shutdown: return HandshakeError::closed;
            case wire_timeout: fail();return HandshakeError::timeout;
            case wire_frame: fail();return HandshakeError::protocol;
            case wire_identity: fail();return HandshakeError::server_identity;
            default: return HandshakeError::state;
            }
        }
    public:
        ClientHandshake(crypto::X25519Private const& local,std::optional<Key> trusted_server,
            HandshakeClock::time_point started,HandshakeClock::time_point deadline)
            : local_(local),trusted_server_(trusted_server),login_{started.time_since_epoch().count(),deadline.time_since_epoch().count()} {}
        ~ClientHandshake() { cancel(); }
        ClientHandshake(ClientHandshake const&)=delete;
        auto operator=(ClientHandshake const&) -> ClientHandshake& = delete;
        auto state() const noexcept -> HandshakeState { return static_cast<HandshakeState>(login_.state); }
        auto settings() const noexcept -> std::optional<ServerSettings> { return state()==HandshakeState::ready ? settings_ : std::nullopt; }
        auto server_key() const noexcept -> std::optional<Key> { return server_key_; }
        auto cancel() noexcept -> void { fail(); login_.state=static_cast<std::uint8_t>(HandshakeState::closed); }
        auto start(Frame frame,Nonce const& nonce,HandshakeClock::time_point now) -> std::expected<std::vector<std::uint8_t>,HandshakeError> {
            if (auto error=transition(wire_derp_key,frame,now)) return std::unexpected(*error);
            Attempt attempt{*this};
            auto remote=std::to_array(login_.server);
            auto public_key=local_.public_key();
            auto shared=box::SharedKey::derive(local_.services(),local_.view(),remote);
            if (!public_key || !shared) return std::unexpected(HandshakeError::backend);
            if (login_.client_info_size>std::size(login_.client_info)) return std::unexpected(HandshakeError::protocol);
            auto plaintext=std::span(login_.client_info).first(login_.client_info_size);
            auto size=key_size+nonce_size+box::tag_size+plaintext.size();
            auto header=encode_header(Type::client_info,size);
            if (!header) return std::unexpected(HandshakeError::protocol);
            std::vector<std::uint8_t> output(header_size+size);
            std::ranges::copy(*header,output.begin());
            std::ranges::copy(*public_key,output.begin()+header_size);
            std::ranges::copy(nonce,output.begin()+header_size+key_size);
            auto encrypted=shared->seal_to(std::span(output).subspan(header_size+key_size+nonce_size),nonce,plaintext);
            if (!encrypted) return std::unexpected(HandshakeError::backend);
            server_key_=remote;
            shared_.emplace(std::move(*shared)); attempt.completed=true;
            return output;
        }
        auto finish(Frame frame,HandshakeClock::time_point now) -> std::expected<ServerSettings,HandshakeError> {
            if (auto error=transition(wire_derp_info,frame,now)) return std::unexpected(*error);
            Attempt attempt{*this};
            auto envelope=parse_server_info(frame);
            if (!envelope || envelope->ciphertext.size()>max_info_plaintext+box::tag_size) return std::unexpected(HandshakeError::protocol);
            std::array<std::uint8_t,max_info_plaintext> plaintext{};
            detail::ClearPlaintext clear{plaintext};
            auto opened=shared_->open_to(plaintext,envelope->nonce,envelope->ciphertext);
            if (!opened) return std::unexpected(opened.error()==box::Error::authentication ? HandshakeError::authentication : HandshakeError::backend);
            auto parsed=parse_server_settings(std::span(plaintext).first(*opened));
            if (!parsed) return std::unexpected(HandshakeError::info);
            if (auto error=transition(wire_derp_check,{},now)) return std::unexpected(*error);
            settings_=*parsed; shared_.reset(); attempt.completed=true;
            return *settings_;
        }
    };

    // The pin comes from configuration or an independently authenticated
    // control channel. A key read from this same stream is not a trust source.
    // This owner has no socket/tasks. The local node key outlives it; the host
    // supplies unique nonce entropy, one absolute deadline, and ordered frames.
    class PinnedClientHandshake : public ClientHandshake {
    public:
        PinnedClientHandshake(crypto::X25519Private const& local,Key const& trusted_server,
            HandshakeClock::time_point started,HandshakeClock::time_point deadline)
            : ClientHandshake(local,trusted_server,started,deadline) {}
    };
}
