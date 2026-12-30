export module snell.owner;
import std;
import crypto;
import snell.record;
import snell.cipher;
import snell.users;
import snell.replay;
import snell.server_start;
import snell.async_record;
import capy;
export namespace snell {
    enum class CredentialError { missing_psk, userkey_too_long, no_users, empty_userkey, duplicate_userkey, invalid_psk_length };
    // Parsed file bytes are consumed, never copied to diagnostics. A null
    // user key permits single-PSK mode; a single key or multi-user table
    // requires a constant-time credential match.
    class Credential {
        Bytes psk_;std::optional<Bytes> user_;std::optional<UserTable> users_;
        Credential(Bytes psk,std::optional<Bytes> user,std::optional<UserTable> users={})
            :psk_(std::move(psk)),user_(std::move(user)),users_(std::move(users)){}
        auto clear() noexcept ->void {crypto::cleanse(psk_);if(user_)crypto::cleanse(*user_);users_.reset();}
    public:
        ~Credential(){clear();}Credential(Credential const&)=delete;auto operator=(Credential const&)->Credential& =delete;
        Credential(Credential&&)=default;auto operator=(Credential&& other) noexcept ->Credential& {
            if(this!=&other){clear();psk_=std::move(other.psk_);user_=std::move(other.user_);users_=std::move(other.users_);}return *this;
        }
        [[nodiscard]] static auto create(Bytes psk,std::optional<Bytes> user)->std::expected<Credential,CredentialError> {
            if(psk.empty() || (user && user->size()>255)) {crypto::cleanse(psk);if(user)crypto::cleanse(*user);return std::unexpected(psk.empty()?CredentialError::missing_psk:CredentialError::userkey_too_long);}
            return Credential(std::move(psk),std::move(user));
        }
        [[nodiscard]] static auto create_multi(Bytes psk,std::vector<SnellUser> users)->std::expected<Credential,CredentialError> {
            auto table=UserTable::create_owning(std::move(users));
            if(psk.empty()){crypto::cleanse(psk);return std::unexpected(CredentialError::missing_psk);}
            if(!table){
                crypto::cleanse(psk);
                switch(table.error()){
                    case UserTableError::no_users: return std::unexpected(CredentialError::no_users);
                    case UserTableError::empty_userkey: return std::unexpected(CredentialError::empty_userkey);
                    case UserTableError::userkey_too_long: return std::unexpected(CredentialError::userkey_too_long);
                    case UserTableError::duplicate_userkey: return std::unexpected(CredentialError::duplicate_userkey);
                }
            }
            return Credential(std::move(psk),std::nullopt,std::move(*table));
        }
        [[nodiscard]] auto psk() const noexcept ->View{return psk_;}
        [[nodiscard]] auto user() const noexcept ->std::optional<View>{if(!user_)return {};return View(*user_);}
        [[nodiscard]] auto user_name(std::optional<std::size_t> index) const noexcept -> std::string_view {
            return users_ && index ? users_->user_name(*index) : std::string_view{};
        }
        [[nodiscard]] auto authenticate(View id) const noexcept
            -> std::expected<std::optional<std::size_t>, StartError> {
            if (users_) {
                if (auto match = users_->authenticate(id)) return match->index;
                return std::unexpected(StartError::unauthorized);
            }
            if (user_ && !crypto::constant_time_equal(*user_, id)) return std::unexpected(StartError::unauthorized);
            return std::nullopt;
        }
    };
    // Shared across workers for one credential generation. Owner must outlive
    // every pending handshake; retirement waits for all streams to drain.
    template<std::size_t Capacity = 0> class ServerOwner {
        Credential credential_;std::shared_ptr<ReplayCache<Capacity>> replay_;std::shared_ptr<ReplayCache<0>> ping_replay_;std::chrono::steady_clock::duration window_;
    public:
        ServerOwner(Credential credential,std::chrono::steady_clock::duration window,std::shared_ptr<ReplayCache<Capacity>> replay,
                    std::shared_ptr<ReplayCache<0>> ping_replay=std::make_shared<ReplayCache<0>>(65536))
            :credential_(std::move(credential)),replay_(std::move(replay)),ping_replay_(std::move(ping_replay)),window_(window){
            if(!replay_ || !ping_replay_ || window<=std::chrono::steady_clock::duration::zero())throw std::invalid_argument("invalid Snell replay window");
        }
        ServerOwner(ServerOwner const&)=delete;auto operator=(ServerOwner const&)->ServerOwner& =delete;
        template<class Socket> auto start(Socket& socket, Deadline deadline) const {
            return server_start(socket, credential_.psk(), *replay_, *ping_replay_, window_, deadline,
                                [this](View id) { return credential_.authenticate(id); });
        }
        template<class Socket>
        auto next_request(Socket& socket, Record<Cipher>& reader, Deadline deadline) const
            -> capy::task<std::expected<NextRequest, StartError>> {
            auto plain = co_await receive_record(socket, reader, deadline);
            if (!plain) {
                switch (plain.error()) {
                    case IoError::timeout: co_return std::unexpected(StartError::timeout);
                    case IoError::truncated: co_return std::unexpected(StartError::truncated);
                    case IoError::record: co_return std::unexpected(StartError::authentication);
                    default: co_return std::unexpected(StartError::transport);
                }
            }
            struct Erase { Bytes& b; ~Erase() { crypto::cleanse(b); } } erase{*plain};
            auto parsed = parse_request(*plain);
            if (!parsed) co_return std::unexpected(StartError::request);
            auto user = credential_.authenticate(parsed->client_id);
            if (!user) co_return std::unexpected(user.error());
            co_return take_request(*parsed, *plain, *user);
        }
        [[nodiscard]] auto psk() const noexcept -> View { return credential_.psk(); }
        [[nodiscard]] auto user_name(std::optional<std::size_t> index) const noexcept -> std::string_view {
            return credential_.user_name(index);
        }
    };
}
