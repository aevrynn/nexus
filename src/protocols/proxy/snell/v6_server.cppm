export module snell.v6_server;
import std;
import crypto;
import snell.record;
import snell.users;
import snell.owner;
import snell.replay;
import snell.async_record;
import snell.server_start;
import snell.server_reply;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import capy;

export namespace snell::v6 {
    // Immutable Snell v6 server credential validating 12..255 byte PSK, precomputing
    // the traffic-shaping profile when mode == default_shaped, and supporting single-PSK,
    // single-user, or constant-time multi-user authentication.
    class ServerCredential {
        Credential identity_;
        Mode mode_;
        std::optional<Profile> profile_;

        ServerCredential(Credential identity, Mode mode, std::optional<Profile> profile)
            : identity_(std::move(identity)), mode_(mode), profile_(std::move(profile)) {}

        static auto prepare(std::expected<Credential, CredentialError> identity, Mode mode)
            -> std::expected<ServerCredential, CredentialError> {
            if (!identity) return std::unexpected(identity.error());
            std::optional<Profile> profile;
            if (mode == Mode::default_shaped) {
                auto derived = Profile::derive(identity->psk());
                if (!derived) return std::unexpected(CredentialError::invalid_psk_length);
                profile.emplace(std::move(*derived));
            }
            return ServerCredential(std::move(*identity), mode, std::move(profile));
        }
    public:
        [[nodiscard]] static auto create(Bytes psk, Mode mode, std::optional<Bytes> user = std::nullopt)
            -> std::expected<ServerCredential, CredentialError> {
            if (!psk.empty() && !valid_psk(psk)) {
                crypto::cleanse(psk);
                if (user) crypto::cleanse(*user);
                return std::unexpected(CredentialError::invalid_psk_length);
            }
            return prepare(Credential::create(std::move(psk), std::move(user)), mode);
        }
        [[nodiscard]] static auto create_multi(Bytes psk, Mode mode, std::vector<SnellUser> users)
            -> std::expected<ServerCredential, CredentialError> {
            if (!psk.empty() && !valid_psk(psk)) {
                crypto::cleanse(psk);
                for (auto& user : users) crypto::cleanse(user.userkey);
                return std::unexpected(CredentialError::invalid_psk_length);
            }
            return prepare(Credential::create_multi(std::move(psk), std::move(users)), mode);
        }
        [[nodiscard]] auto psk() const noexcept -> View { return identity_.psk(); }
        [[nodiscard]] auto mode() const noexcept -> Mode { return mode_; }
        [[nodiscard]] auto profile() const noexcept -> Profile const* { return profile_ ? &*profile_ : nullptr; }
        [[nodiscard]] auto identity() const noexcept -> Credential const& { return identity_; }
    };

    using ServerStart = Started<RecordReader>;

    inline auto map_record_io_to_start(RecordIoError err) noexcept -> StartError {
        switch (err) {
            case RecordIoError::timeout: return StartError::timeout;
            case RecordIoError::transport: return StartError::transport;
            case RecordIoError::truncated: return StartError::truncated;
            case RecordIoError::crypto: return StartError::crypto;
            case RecordIoError::authentication: return StartError::authentication;
            case RecordIoError::protocol: return StartError::request;
        }
        return StartError::request;
    }

    // Shared across workers for one Snell v6 credential generation.
    template<std::size_t Capacity = 0> class ServerOwner {
        static constexpr std::size_t max_request_header_bytes = 3 + 255 + 1 + 255 + 2;

        ServerCredential credential_;
        std::shared_ptr<ReplayCache<Capacity>> replay_;
        std::shared_ptr<ReplayCache<0>> ping_replay_;
        std::chrono::steady_clock::duration window_;

        template<class Socket>
        auto read_and_auth_request(Socket& socket, RecordReader& reader, bool check_replay, Deadline deadline) const
            -> capy::task<std::expected<NextRequest, StartError>> {
            auto first = co_await receive_record_detailed(socket, reader, credential_.psk(), deadline);
            if (!first) co_return std::unexpected(map_record_io_to_start(first.error()));
            if (first->empty()) co_return std::unexpected(StartError::request);

            Bytes plain = std::move(*first);
            struct CleansePlain { Bytes& b; ~CleansePlain() { crypto::cleanse(b); } } cleanse_plain{plain};

            // Large userkey + host requests can exceed a shaped profile's first_record_cap (>=256B).
            auto parsed = snell::parse_request(plain);
            while (!parsed && parsed.error() == RequestError::incomplete && plain.size() < max_request_header_bytes) {
                if (plain.capacity() < max_request_header_bytes) plain.reserve(max_request_header_bytes);
                auto cont = co_await receive_record_detailed(socket, reader, credential_.psk(), deadline);
                if (!cont) co_return std::unexpected(map_record_io_to_start(cont.error()));
                if (cont->empty()) co_return std::unexpected(StartError::request);
                plain.insert(plain.end(), cont->begin(), cont->end());
                crypto::cleanse(*cont);
                parsed = snell::parse_request(plain);
            }
            if (!parsed) co_return std::unexpected(StartError::request);
            // snell-server v6.0.0b4 rejects UDP tunnel requests carrying trailing bytes in the handshake record.
            if (parsed->request.command == 6 && parsed->consumed < plain.size())
                co_return std::unexpected(StartError::request);

            auto user = credential_.identity().authenticate(parsed->client_id);
            if (!user) co_return std::unexpected(user.error());

            // Publish salt to replay cache strictly after authentication succeeds (encrypted modes only).
            // Isolate ping salts into ping_replay_ so pings cannot exhaust tunnel replay capacity.
            if (check_replay && reader.salt().has_value()) {
                auto published = parsed->request.command == 0
                    ? publish_salt(*ping_replay_, *reader.salt(), window_)
                    : publish_salt(*replay_, *reader.salt(), window_);
                if (!published) co_return std::unexpected(published.error());
            }

            co_return take_request(*parsed, plain, *user);
        }

    public:
        ServerOwner(
            ServerCredential credential, std::chrono::steady_clock::duration window,
            std::shared_ptr<ReplayCache<Capacity>> replay,
            std::shared_ptr<ReplayCache<0>> ping_replay = std::make_shared<ReplayCache<0>>(65536))
            : credential_(std::move(credential)), replay_(std::move(replay)),
              ping_replay_(std::move(ping_replay)), window_(window) {
            if (!replay_ || !ping_replay_ || window <= std::chrono::steady_clock::duration::zero())
                throw std::invalid_argument("invalid Snell v6 replay window");
        }
        ServerOwner(ServerOwner const&) = delete;
        auto operator=(ServerOwner const&) -> ServerOwner& = delete;

        [[nodiscard]] auto psk() const noexcept -> View { return credential_.psk(); }
        [[nodiscard]] auto mode() const noexcept -> Mode { return credential_.mode(); }
        [[nodiscard]] auto user_name(std::optional<std::size_t> index) const noexcept -> std::string_view {
            return credential_.identity().user_name(index);
        }

        template<class Socket>
        auto start(Socket& socket, Deadline deadline) const -> capy::task<std::expected<ServerStart, StartError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto reader = RecordReader::create(credential_.mode(), credential_.profile());
            if (!reader) co_return std::unexpected(StartError::crypto);
            auto req = co_await read_and_auth_request(socket, *reader, true, deadline);
            if (!req) co_return std::unexpected(req.error());
            guard.done = true;
            co_return ServerStart{std::move(*req), std::move(*reader)};
        }

        template<class Socket>
        auto next_request(Socket& socket, RecordReader& reader, Deadline deadline) const
            -> capy::task<std::expected<NextRequest, StartError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto req = co_await read_and_auth_request(socket, reader, false, deadline);
            if (!req) co_return std::unexpected(req.error());
            guard.done = true;
            co_return std::move(*req);
        }

        template<class Socket>
        auto reply_initial(Socket& socket, View payload, Deadline deadline) const
            -> capy::task<std::expected<RecordWriter, IoError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto writer = RecordWriter::create(credential_.mode(), credential_.psk(), credential_.profile());
            if (!writer) co_return std::unexpected(IoError::record);
            auto sent = co_await send_stream(socket, *writer, payload, deadline);
            if (!sent) co_return std::unexpected(sent.error());
            guard.done = true;
            co_return std::move(*writer);
        }

        template<class Socket>
        auto reply_tunnel(Socket& socket, View early, Deadline deadline) const
            -> capy::task<std::expected<RecordWriter, IoError>> {
            auto payload = encode_tunnel_reply(early);
            co_return co_await reply_initial(socket, payload, deadline);
        }

        template<class Socket>
        auto reply_tunnel_reuse(Socket& socket, RecordWriter& writer, View early, Deadline deadline) const
            -> capy::task<std::expected<void, IoError>> {
            auto payload = encode_tunnel_reply(early);
            co_return co_await send_stream(socket, writer, payload, deadline);
        }

        template<class Socket>
        auto reply_error(Socket& socket, std::uint8_t code, std::string_view message, Deadline deadline) const
            -> capy::task<std::expected<RecordWriter, IoError>> {
            auto payload = encode_error_reply(code, message);
            co_return co_await reply_initial(socket, payload, deadline);
        }

        template<class Socket>
        auto reply_error_reuse(
            Socket& socket, RecordWriter& writer, std::uint8_t code, std::string_view message, Deadline deadline) const
            -> capy::task<std::expected<void, IoError>> {
            auto payload = encode_error_reply(code, message);
            co_return co_await send_stream(socket, writer, payload, deadline);
        }

        template<class Socket>
        auto reply_pong(Socket& socket, Deadline deadline) const -> capy::task<std::expected<void, IoError>> {
            static constexpr std::array<std::uint8_t, 1> pong{0x01};
            auto writer = co_await reply_initial(socket, pong, deadline);
            if (!writer) co_return std::unexpected(writer.error());
            co_return std::expected<void, IoError>{};
        }
    };

    // Bidirectional Snell v6 server stream supporting clean EOF and connection reuse.
    template<class Socket> class ServerStream {
        Socket& socket_;
        RecordReader reader_;
        RecordWriter writer_;
        Bytes cache_;
        std::size_t offset_ = 0;
        std::size_t writers_ = 0;
        capy::async_mutex write_lock_;
        bool active_ = true;
        bool reading_ = false;
        bool input_eof_ = false;
        bool output_eof_ = false;

    public:
        ServerStream(Socket& socket, RecordReader reader, RecordWriter writer, Bytes early)
            : socket_(socket), reader_(std::move(reader)), writer_(std::move(writer)), cache_(std::move(early)) {}
        ServerStream(ServerStream const&) = delete;
        auto operator=(ServerStream const&) -> ServerStream& = delete;

        auto cancel() noexcept -> void {
            if (active_) {
                active_ = false;
                socket_.cancel();
            }
        }

        [[nodiscard]] auto finish() -> std::optional<std::pair<RecordReader, RecordWriter>> {
            if (!active_ || reading_ || writers_ || !input_eof_ || !output_eof_ || offset_ != cache_.size())
                return std::nullopt;
            if (!reader_.resume() || !writer_.resume()) {
                cancel();
                return std::nullopt;
            }
            active_ = false;
            return std::pair<RecordReader, RecordWriter>(std::move(reader_), std::move(writer_));
        }

        auto send(View bytes, Deadline deadline) -> capy::task<bool> {
            ++writers_;
            struct Waiting { ServerStream& s; ~Waiting() { --s.writers_; } } waiting{*this};
            auto [ec, lock] = co_await write_lock_.scoped_lock();
            if (ec || !active_ || output_eof_) co_return false;
            struct Guard { ServerStream& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{*this};
            if (!bytes.empty()) {
                if (!co_await send_stream(socket_, writer_, bytes, deadline)) co_return false;
            }
            guard.done = true;
            co_return true;
        }

        auto close_output(Deadline deadline) -> capy::task<bool> {
            ++writers_;
            struct Waiting { ServerStream& s; ~Waiting() { --s.writers_; } } waiting{*this};
            auto [ec, lock] = co_await write_lock_.scoped_lock();
            if (ec || !active_ || output_eof_) co_return false;
            struct Guard { ServerStream& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{*this};
            if (!co_await send_eof(socket_, writer_, deadline)) co_return false;
            output_eof_ = true;
            guard.done = true;
            co_return true;
        }

        auto read(std::span<std::uint8_t> output, Deadline deadline) -> capy::task<std::expected<std::size_t, IoError>> {
            if (!active_ || reading_ || output.empty()) co_return std::unexpected(IoError::state);
            reading_ = true;
            struct Guard { ServerStream& s; bool done = false; ~Guard() { s.reading_ = false; if (!done) s.cancel(); } } guard{*this};
            if (offset_ == cache_.size() && !input_eof_) {
                auto next = co_await receive_record(socket_, reader_, {}, deadline);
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
