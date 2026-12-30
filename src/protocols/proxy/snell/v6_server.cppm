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
        Bytes psk_;
        Mode mode_ = Mode::default_shaped;
        std::optional<Profile> profile_;
        std::optional<Bytes> user_;
        std::optional<UserTable> users_;

        ServerCredential(
            Bytes psk, Mode mode, std::optional<Profile> profile,
            std::optional<Bytes> user, std::optional<UserTable> users) noexcept
            : psk_(std::move(psk)), mode_(mode), profile_(std::move(profile)),
              user_(std::move(user)), users_(std::move(users)) {}

        auto clear() noexcept -> void {
            crypto::cleanse(psk_);
            if (user_) crypto::cleanse(*user_);
            users_.reset();
            profile_.reset();
        }

        static auto validate_psk_err(View psk) noexcept -> std::optional<CredentialError> {
            if (psk.empty()) return CredentialError::missing_psk;
            if (!valid_psk(psk)) return CredentialError::invalid_psk_length;
            return std::nullopt;
        }

    public:
        ~ServerCredential() { clear(); }
        ServerCredential(ServerCredential const&) = delete;
        auto operator=(ServerCredential const&) -> ServerCredential& = delete;
        ServerCredential(ServerCredential&& other) noexcept = default;
        auto operator=(ServerCredential&& other) noexcept -> ServerCredential& {
            if (this != &other) {
                clear();
                psk_ = std::move(other.psk_);
                mode_ = other.mode_;
                profile_ = std::move(other.profile_);
                user_ = std::move(other.user_);
                users_ = std::move(other.users_);
            }
            return *this;
        }

        [[nodiscard]] static auto create(Bytes psk, Mode mode, std::optional<Bytes> user = std::nullopt)
            -> std::expected<ServerCredential, CredentialError> {
            if (auto err = validate_psk_err(psk)) {
                crypto::cleanse(psk);
                if (user) crypto::cleanse(*user);
                return std::unexpected(*err);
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
            return ServerCredential(std::move(psk), mode, std::move(profile), std::move(user), std::nullopt);
        }

        [[nodiscard]] static auto create_multi(Bytes psk, Mode mode, std::vector<SnellUser> users)
            -> std::expected<ServerCredential, CredentialError> {
            auto table = UserTable::create_owning(std::move(users));
            if (auto err = validate_psk_err(psk)) {
                crypto::cleanse(psk);
                return std::unexpected(*err);
            }
            if (!table) {
                crypto::cleanse(psk);
                switch (table.error()) {
                    case UserTableError::no_users: return std::unexpected(CredentialError::no_users);
                    case UserTableError::empty_userkey: return std::unexpected(CredentialError::empty_userkey);
                    case UserTableError::userkey_too_long: return std::unexpected(CredentialError::userkey_too_long);
                    case UserTableError::duplicate_userkey: return std::unexpected(CredentialError::duplicate_userkey);
                }
            }
            std::optional<Profile> profile;
            if (mode == Mode::default_shaped) {
                auto derived = Profile::derive(psk);
                if (!derived) {
                    crypto::cleanse(psk);
                    return std::unexpected(CredentialError::invalid_psk_length);
                }
                profile.emplace(std::move(*derived));
            }
            return ServerCredential(std::move(psk), mode, std::move(profile), std::nullopt, std::move(*table));
        }

        [[nodiscard]] auto psk() const noexcept -> View { return psk_; }
        [[nodiscard]] auto mode() const noexcept -> Mode { return mode_; }
        [[nodiscard]] auto profile() const noexcept -> Profile const* { return profile_ ? &*profile_ : nullptr; }
        [[nodiscard]] auto is_multi_user() const noexcept -> bool { return users_.has_value(); }
        [[nodiscard]] auto users() const noexcept -> UserTable const* { return users_ ? &*users_ : nullptr; }

        [[nodiscard]] auto authenticate(Request const& request) const noexcept -> std::optional<UserMatch> {
            if (!users_) return std::nullopt;
            return users_->authenticate(request.client_id);
        }

        [[nodiscard]] auto accepts(Request const& request) const noexcept -> bool {
            if (users_) return users_->authenticate(request.client_id).has_value();
            return !user_ || crypto::constant_time_equal(*user_, request.client_id);
        }
    };

    struct ServerStart {
        Request request;
        Bytes early;
        RecordReader reader;
        std::optional<std::size_t> user_index;
        std::string user_name;

        ServerStart(Request r, Bytes e, RecordReader rd, std::optional<std::size_t> uid = std::nullopt, std::string uname = {})
            : request(std::move(r)), early(std::move(e)), reader(std::move(rd)),
              user_index(uid), user_name(std::move(uname)) {}
        ServerStart(ServerStart&&) noexcept = default;
        auto operator=(ServerStart&&) noexcept -> ServerStart& = default;
        ServerStart(ServerStart const&) = delete;
    };

    struct NextRequest {
        Request request;
        Bytes early;
        std::optional<std::size_t> user_index;
        std::string user_name;
    };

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
            struct CleanseId { Request& req; ~CleanseId() { crypto::cleanse(req.client_id); } } cleanse_id{parsed->request};

            // snell-server v6.0.0b4 rejects UDP tunnel requests carrying trailing bytes in the handshake record.
            if (parsed->request.command == 6 && parsed->consumed < plain.size())
                co_return std::unexpected(StartError::request);

            std::optional<std::size_t> user_index;
            std::string user_name;
            if (credential_.is_multi_user()) {
                auto matched = credential_.authenticate(parsed->request);
                if (!matched) co_return std::unexpected(StartError::unauthorized);
                user_index = matched->index;
                user_name = std::string(matched->name);
            } else if (!credential_.accepts(parsed->request)) {
                co_return std::unexpected(StartError::unauthorized);
            }

            // Publish salt to replay cache strictly after authentication succeeds (encrypted modes only).
            // Isolate ping salts into ping_replay_ so pings cannot exhaust tunnel replay capacity.
            if (check_replay && reader.salt().has_value()) {
                if (parsed->request.command == 0) {
                    auto pub = ping_replay_->publish(*reader.salt(), std::chrono::steady_clock::now(), window_);
                    if (pub == ReplayCache<0>::Result::replay) co_return std::unexpected(StartError::replay);
                    if (pub != ReplayCache<0>::Result::accepted) co_return std::unexpected(StartError::capacity);
                } else {
                    auto pub = replay_->publish(*reader.salt(), std::chrono::steady_clock::now(), window_);
                    if (pub == ReplayCache<Capacity>::Result::replay) co_return std::unexpected(StartError::replay);
                    if (pub != ReplayCache<Capacity>::Result::accepted) co_return std::unexpected(StartError::capacity);
                }
            }

            Bytes early(plain.begin() + static_cast<std::ptrdiff_t>(parsed->consumed), plain.end());
            crypto::cleanse(parsed->request.client_id);
            parsed->request.client_id.clear();
            co_return NextRequest{std::move(parsed->request), std::move(early), user_index, std::move(user_name)};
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

        [[nodiscard]] auto credential() const noexcept -> ServerCredential const& { return credential_; }
        [[nodiscard]] auto psk() const noexcept -> View { return credential_.psk(); }
        [[nodiscard]] auto mode() const noexcept -> Mode { return credential_.mode(); }
        [[nodiscard]] auto user_name(std::size_t index) const noexcept -> std::string_view {
            auto const* table = credential_.users();
            return table ? table->user_name(index) : std::string_view{};
        }

        template<class Socket>
        auto start(Socket& socket, Deadline deadline) const -> capy::task<std::expected<ServerStart, StartError>> {
            struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
            auto reader = RecordReader::create(credential_.mode(), credential_.profile());
            if (!reader) co_return std::unexpected(StartError::crypto);
            auto req = co_await read_and_auth_request(socket, *reader, true, deadline);
            if (!req) co_return std::unexpected(req.error());
            guard.done = true;
            co_return ServerStart(
                std::move(req->request), std::move(req->early), std::move(*reader),
                req->user_index, std::move(req->user_name));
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
