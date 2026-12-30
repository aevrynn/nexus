export module snell.v6_client;
import std;
import crypto;
import snell.record;
import snell.owner;
import snell.async_record;
import snell.client_start;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import capy;

export namespace snell::v6 {
    // Immutable Snell v6 client credential enforcing 12..255 byte PSK and optional <=255 byte userkey.
    class ClientCredential {
        Bytes psk_;
        Mode mode_ = Mode::default_shaped;
        std::optional<Profile> profile_;
        std::optional<Bytes> user_;

        ClientCredential(Bytes psk, Mode mode, std::optional<Profile> profile, std::optional<Bytes> user) noexcept
            : psk_(std::move(psk)), mode_(mode), profile_(std::move(profile)), user_(std::move(user)) {}

        auto clear() noexcept -> void {
            crypto::cleanse(psk_);
            if (user_) crypto::cleanse(*user_);
            profile_.reset();
        }

    public:
        ~ClientCredential() { clear(); }
        ClientCredential(ClientCredential const&) = delete;
        auto operator=(ClientCredential const&) -> ClientCredential& = delete;
        ClientCredential(ClientCredential&&) noexcept = default;
        auto operator=(ClientCredential&& other) noexcept -> ClientCredential& {
            if (this != &other) {
                clear();
                psk_ = std::move(other.psk_);
                mode_ = other.mode_;
                profile_ = std::move(other.profile_);
                user_ = std::move(other.user_);
            }
            return *this;
        }

        [[nodiscard]] static auto create(Bytes psk, Mode mode, std::optional<Bytes> user = std::nullopt)
            -> std::expected<ClientCredential, CredentialError> {
            if (psk.empty()) {
                crypto::cleanse(psk);
                if (user) crypto::cleanse(*user);
                return std::unexpected(CredentialError::missing_psk);
            }
            if (!valid_psk(psk)) {
                crypto::cleanse(psk);
                if (user) crypto::cleanse(*user);
                return std::unexpected(CredentialError::invalid_psk_length);
            }
            if (user && user->size() > 255) {
                crypto::cleanse(psk);
                crypto::cleanse(*user);
                return std::unexpected(CredentialError::userkey_too_long);
            }
            std::optional<Profile> profile;
            if (mode == Mode::default_shaped) {
                auto derived = Profile::derive(psk);
                if (!derived) {
                    crypto::cleanse(psk);
                    if (user) crypto::cleanse(*user);
                    return std::unexpected(CredentialError::invalid_psk_length);
                }
                profile.emplace(std::move(*derived));
            }
            return ClientCredential(std::move(psk), mode, std::move(profile), std::move(user));
        }

        [[nodiscard]] auto psk() const noexcept -> View { return psk_; }
        [[nodiscard]] auto mode() const noexcept -> Mode { return mode_; }
        [[nodiscard]] auto profile() const noexcept -> Profile const* { return profile_ ? &*profile_ : nullptr; }
        [[nodiscard]] auto user() const noexcept -> std::optional<View> {
            if (!user_) return std::nullopt;
            return View(*user_);
        }
    };

    struct ClientReply {
        RecordReader reader;
        Bytes early;
        ClientReply(RecordReader r, Bytes e) : reader(std::move(r)), early(std::move(e)) {}
        ClientReply(ClientReply&&) noexcept = default;
        auto operator=(ClientReply&&) noexcept -> ClientReply& = default;
    };

    struct ClientConnected {
        RecordReader reader;
        RecordWriter writer;
        Bytes early;
        ClientConnected(RecordReader r, RecordWriter w, Bytes e)
            : reader(std::move(r)), writer(std::move(w)), early(std::move(e)) {}
        ClientConnected(ClientConnected&&) noexcept = default;
        auto operator=(ClientConnected&&) noexcept -> ClientConnected& = default;
    };

    class ClientOwner;
    template<class Socket> class ClientStream;

    // Move-only connection reuse token binding v6 reader/writer state to its transport and owner.
    template<class Socket> class ClientReuse {
        friend class ClientOwner;
        friend class ClientStream<Socket>;

        Socket* socket_ = nullptr;
        ClientOwner const* owner_ = nullptr;
        RecordReader reader_;
        RecordWriter writer_;
        unsigned phase_ = 0;

        ClientReuse(Socket& socket, ClientOwner const& owner, RecordReader reader, RecordWriter writer)
            : socket_(&socket), owner_(&owner), reader_(std::move(reader)), writer_(std::move(writer)) {}

        [[nodiscard]] auto claim(Socket& socket, ClientOwner const& owner)
            -> std::optional<std::pair<RecordReader, RecordWriter>> {
            if (socket_ != &socket || owner_ != &owner || phase_ != 2) return std::nullopt;
            socket_ = nullptr;
            return std::pair<RecordReader, RecordWriter>(std::move(reader_), std::move(writer_));
        }

    public:
        ClientReuse(ClientReuse const&) = delete;
        auto operator=(ClientReuse const&) -> ClientReuse& = delete;
        ClientReuse(ClientReuse&& other) noexcept
            : socket_(std::exchange(other.socket_, nullptr)), owner_(other.owner_),
              reader_(std::move(other.reader_)), writer_(std::move(other.writer_)), phase_(other.phase_) {}
        auto operator=(ClientReuse&& other) noexcept -> ClientReuse& {
            if (this != &other) {
                if (socket_) socket_->cancel();
                socket_ = std::exchange(other.socket_, nullptr);
                owner_ = other.owner_;
                reader_ = std::move(other.reader_);
                writer_ = std::move(other.writer_);
                phase_ = other.phase_;
            }
            return *this;
        }
        ~ClientReuse() { if (socket_) socket_->cancel(); }

        [[nodiscard]] auto can_resume(Socket const& socket, ClientOwner const& owner) const noexcept -> bool {
            return socket_ == &socket && owner_ == &owner && phase_ == 0;
        }
    };

    class ClientOwner {
        ClientCredential credential_;

        auto encode_client_request(Request& request, View early) const -> std::expected<Bytes, IoError> {
            if (!request.client_id.empty()) return std::unexpected(IoError::state);
            if (auto user = credential_.user()) request.client_id.assign(user->begin(), user->end());
            auto plain = encode_request(request, early);
            if (!plain) return std::unexpected(IoError::record);
            return std::move(*plain);
        }

    public:
        explicit ClientOwner(ClientCredential credential) : credential_(std::move(credential)) {}
        ClientOwner(ClientOwner const&) = delete;
        auto operator=(ClientOwner const&) -> ClientOwner& = delete;

        [[nodiscard]] auto credential() const noexcept -> ClientCredential const& { return credential_; }
        [[nodiscard]] auto mode() const noexcept -> Mode { return credential_.mode(); }

        template<class Socket>
        auto start_with_salt(
            Socket& socket, Request request, View early,
            std::span<std::uint8_t const, salt_len> salt, Deadline deadline) const
            -> capy::task<std::expected<RecordWriter, IoError>> {
            struct ClearReq { Request& r; ~ClearReq() { crypto::cleanse(r.client_id); } } clear_req{request};
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(IoError::timeout);
            auto plain = encode_client_request(request, early);
            if (!plain) co_return std::unexpected(plain.error());
            struct ClearPlain { Bytes& b; ~ClearPlain() { crypto::cleanse(b); } } clear_plain{*plain};
            auto writer = RecordWriter::create_with_salt(
                credential_.mode(), credential_.psk(), credential_.profile(), salt);
            if (!writer) co_return std::unexpected(IoError::record);
            if (auto sent = co_await send_stream(socket, *writer, *plain, deadline); !sent)
                co_return std::unexpected(sent.error());
            guard.done = true;
            co_return std::move(*writer);
        }

        template<class Socket>
        auto start(Socket& socket, Request request, View early, Deadline deadline) const
            -> capy::task<std::expected<RecordWriter, IoError>> {
            std::array<std::uint8_t, salt_len> salt{};
            if (credential_.mode() != Mode::unsafe_raw && !crypto::random_bytes(salt))
                co_return std::unexpected(IoError::record);
            co_return co_await start_with_salt(socket, std::move(request), early, salt, deadline);
        }

        template<class Socket>
        auto reply(Socket& socket, Deadline deadline) const -> capy::task<std::expected<ClientReply, ReplyError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto reader = RecordReader::create(credential_.mode(), credential_.profile());
            if (!reader) co_return std::unexpected(ReplyError(IoError::record));
            auto rec = co_await receive_record(socket, *reader, credential_.psk(), deadline);
            if (!rec) co_return std::unexpected(ReplyError(rec.error()));
            auto parsed = parse_reply(*rec);
            if (!parsed) co_return std::unexpected(parsed.error());
            guard.done = true;
            co_return ClientReply(std::move(*reader), Bytes(parsed->begin(), parsed->end()));
        }

        template<class Socket>
        auto connect(Socket& socket, Request request, View early, Deadline deadline) const
            -> capy::task<std::expected<ClientConnected, ReplyError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto writer = co_await start(socket, std::move(request), early, deadline);
            if (!writer) co_return std::unexpected(ReplyError(writer.error()));
            auto rep = co_await reply(socket, deadline);
            if (!rep) co_return std::unexpected(rep.error());
            guard.done = true;
            co_return ClientConnected(std::move(rep->reader), std::move(*writer), std::move(rep->early));
        }

        template<class Socket>
        auto open_udp(Socket& socket, Deadline deadline) const
            -> capy::task<std::expected<ClientConnected, ReplyError>> {
            auto connected = co_await connect(socket, Request{6, {}, {}, 0}, {}, deadline);
            if (!connected) co_return std::unexpected(connected.error());
            if (!connected->early.empty()) {
                socket.cancel();
                co_return std::unexpected(ReplyError(IoError::record));
            }
            co_return std::move(*connected);
        }

        template<class Socket>
        auto ping(Socket& socket, Deadline deadline) const -> capy::task<std::expected<void, IoError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto writer = co_await start(socket, Request{0, {}, {}, 0}, {}, deadline);
            if (!writer) co_return std::unexpected(writer.error());
            auto reader = RecordReader::create(credential_.mode(), credential_.profile());
            if (!reader) co_return std::unexpected(IoError::record);
            auto rec = co_await receive_record(socket, *reader, credential_.psk(), deadline);
            if (!rec) co_return std::unexpected(rec.error());
            if (rec->size() != 1 || (*rec)[0] != 0x01) co_return std::unexpected(IoError::record);
            guard.done = true;
            co_return std::expected<void, IoError>{};
        }

        template<class Socket>
        auto resume_start(
            Socket& socket, ClientReuse<Socket> reuse, Request request, View early, Deadline deadline) const
            -> capy::task<std::expected<ClientReuse<Socket>, IoError>> {
            struct ClearReq { Request& r; ~ClearReq() { crypto::cleanse(r.client_id); } } clear_req{request};
            if (reuse.socket_ != &socket || reuse.owner_ != this || reuse.phase_ != 0 ||
                !request.client_id.empty() || request.command != 5) {
                co_return std::unexpected(IoError::state);
            }
            reuse.phase_ = 1;
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto plain = encode_client_request(request, early);
            if (!plain) co_return std::unexpected(plain.error());
            struct ClearPlain { Bytes& b; ~ClearPlain() { crypto::cleanse(b); } } clear_plain{*plain};
            if (auto sent = co_await send_stream(socket, reuse.writer_, *plain, deadline); !sent)
                co_return std::unexpected(sent.error());
            reuse.phase_ = 2;
            guard.done = true;
            co_return std::move(reuse);
        }
    };

    // Bidirectional Snell v6 client stream supporting lazy server reply and connection reuse.
    template<class Socket> class ClientStream {
        Socket& socket_;
        ClientOwner const& owner_;
        RecordWriter writer_;
        std::optional<RecordReader> reader_;
        capy::async_mutex write_lock_;
        Bytes cache_;
        std::size_t offset_ = 0;
        std::size_t writers_ = 0;
        bool active_ = true;
        bool reading_ = false;
        bool input_eof_ = false;
        bool output_eof_ = false;
        bool reused_reply_ = false;
        std::optional<ReplyError> reply_error_;

        ClientStream(Socket& socket, ClientOwner const& owner, RecordReader reader, RecordWriter writer)
            : socket_(socket), owner_(owner), writer_(std::move(writer)),
              reader_(std::move(reader)), reused_reply_(true) {}

    public:
        ClientStream(Socket& socket, ClientOwner const& owner, RecordWriter writer)
            : socket_(socket), owner_(owner), writer_(std::move(writer)) {}

        static auto resume(Socket& socket, ClientOwner const& owner, ClientReuse<Socket>&& reuse)
            -> std::unique_ptr<ClientStream> {
            auto records = reuse.claim(socket, owner);
            if (!records) return {};
            try {
                return std::unique_ptr<ClientStream>(
                    new ClientStream(socket, owner, std::move(records->first), std::move(records->second)));
            } catch (...) {
                socket.cancel();
                throw;
            }
        }

        ClientStream(ClientStream const&) = delete;
        auto operator=(ClientStream const&) -> ClientStream& = delete;

        auto cancel() noexcept -> void {
            if (active_) {
                active_ = false;
                socket_.cancel();
            }
        }

        [[nodiscard]] auto finish() -> std::optional<ClientReuse<Socket>> {
            if (!active_ || reading_ || writers_ || !reader_ || reused_reply_ ||
                !input_eof_ || !output_eof_ || offset_ != cache_.size()) {
                return std::nullopt;
            }
            if (!reader_->resume() || !writer_.resume()) {
                cancel();
                return std::nullopt;
            }
            active_ = false;
            return ClientReuse<Socket>(socket_, owner_, std::move(*reader_), std::move(writer_));
        }

        [[nodiscard]] auto reply_pending() const noexcept -> bool { return !reader_ || reused_reply_; }
        [[nodiscard]] auto reply_error() const noexcept -> std::optional<ReplyError> const& { return reply_error_; }

        auto send(View bytes, Deadline deadline) -> capy::task<bool> {
            ++writers_;
            struct Waiting { ClientStream& s; ~Waiting() { --s.writers_; } } waiting{*this};
            auto [ec, lock] = co_await write_lock_.scoped_lock();
            if (ec || !active_ || output_eof_) co_return false;
            struct Guard { ClientStream& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{*this};
            if (!bytes.empty()) {
                if (!co_await send_stream(socket_, writer_, bytes, deadline)) co_return false;
            }
            guard.done = true;
            co_return true;
        }

        auto close_output(Deadline deadline) -> capy::task<bool> {
            ++writers_;
            struct Waiting { ClientStream& s; ~Waiting() { --s.writers_; } } waiting{*this};
            auto [ec, lock] = co_await write_lock_.scoped_lock();
            if (ec || !active_ || output_eof_) co_return false;
            struct Guard { ClientStream& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{*this};
            if (!co_await send_eof(socket_, writer_, deadline)) co_return false;
            output_eof_ = true;
            guard.done = true;
            co_return true;
        }

        auto read(std::span<std::uint8_t> output, Deadline deadline) -> capy::task<std::expected<std::size_t, IoError>> {
            if (!active_ || reading_ || output.empty()) co_return std::unexpected(IoError::state);
            reading_ = true;
            struct Guard { ClientStream& s; bool done = false; ~Guard() { s.reading_ = false; if (!done) s.cancel(); } } guard{*this};
            if (!reader_) {
                auto response = co_await owner_.reply(socket_, deadline);
                if (!response) {
                    reply_error_ = std::move(response.error());
                    co_return std::unexpected(IoError::record);
                }
                reader_.emplace(std::move(response->reader));
                cache_ = std::move(response->early);
                offset_ = 0;
            } else if (reused_reply_) {
                auto rec = co_await receive_record(socket_, *reader_, {}, deadline);
                if (!rec) co_return std::unexpected(rec.error());
                auto parsed = parse_reply(*rec);
                if (!parsed) {
                    reply_error_ = std::move(parsed.error());
                    co_return std::unexpected(IoError::record);
                }
                offset_ = rec->size() - parsed->size();
                cache_ = std::move(*rec);
                reused_reply_ = false;
            }
            if (offset_ == cache_.size() && !input_eof_) {
                auto next = co_await receive_record(socket_, *reader_, {}, deadline);
                if (!next) co_return std::unexpected(next.error());
                cache_ = std::move(*next);
                offset_ = 0;
                if (cache_.empty()) input_eof_ = true;
            }
            if (input_eof_) {
                guard.done = true;
                co_return std::size_t{0};
            }
            auto const n = std::min(output.size(), cache_.size() - offset_);
            std::ranges::copy(std::span(cache_).subspan(offset_, n), output.begin());
            offset_ += n;
            guard.done = true;
            co_return n;
        }
    };
}
