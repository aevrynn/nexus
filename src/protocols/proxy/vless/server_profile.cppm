export module vless.server_profile;
import std;
import platform.os_fs;
import vless;
import rulefile;
import utility;
import tls.server_handshake_io;
export import memory.budget;
export namespace vless {
    // Immutable startup snapshot. Each session obtains its own handshake state
    // and a retained key reference; the snapshot outlives calls to these methods.
    class ServerProfile {
        std::optional<tls::ServerCredential> credential_;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_;
        std::vector<std::string> alpn_;
        std::shared_ptr<tls::EchServerKeys const> ech_keys_;
        std::shared_ptr<UserTable const> users_;
        ServerProfile(std::optional<tls::ServerCredential>&& credential,std::shared_ptr<UserTable const> users,
            std::shared_ptr<tls::AtomicServerCredential> atomic_credential={})
            : credential_(std::move(credential)),atomic_credential_(std::move(atomic_credential)),users_(std::move(users)) {}
    public:
        ServerProfile(ServerProfile const&)=delete;
        auto operator=(ServerProfile const&) -> ServerProfile& = delete;
        ServerProfile(ServerProfile&&)=default;
        auto operator=(ServerProfile&&) -> ServerProfile& = default;
        [[nodiscard]] static auto create(std::span<std::uint8_t const> certificate,
            std::span<std::uint8_t const> private_key,std::span<UserId const> users)
            -> std::expected<ServerProfile,std::string> {
            auto table=UserTable::create(users);
            if (!table) return std::unexpected("invalid VLESS users");
            auto credential=tls::ServerCredential::create(certificate,private_key);
            if (!credential) return std::unexpected("invalid or mismatched TLS credential");
            return ServerProfile(std::move(*credential),std::move(*table));
        }
        // File contents are snapshotted before any listener starts. Certificate
        // and key are DER or PEM; the PEM certificate file may include a leaf-first chain.
        [[nodiscard]] static auto load(std::string_view certificate_path,std::string_view key_path,
            std::span<std::string const> user_paths) -> std::expected<ServerProfile,std::string> {
            if (!platform::is_absolute_path(certificate_path))
                return std::unexpected("certificate path must be absolute");
            if (user_paths.empty()) return std::unexpected("invalid VLESS users");
            auto certificate=rulefile::read_regular_file(certificate_path);
            if (!certificate) return std::unexpected("certificate file: " + certificate.error());
            auto key=rulefile::read_private_file(key_path);
            if (!key) return std::unexpected("private key file: " + key.error());
            std::vector<UserId> users; users.reserve(user_paths.size());
            struct WipeUsers { std::vector<UserId>& u; ~WipeUsers() { for (auto& id : u) utility::secure_zero(std::span{id}); } } wipe_u{users};
            for (auto const& path:user_paths) {
                auto content=rulefile::read_private_file(path);
                if (!content) return std::unexpected("UUID file: " + content.error());
                auto bytes=content->bytes();
                if (!bytes.empty() && bytes.back()=='\n') {
                    bytes=bytes.first(bytes.size()-1);
                    if (!bytes.empty() && bytes.back()=='\r') bytes=bytes.first(bytes.size()-1);
                }
                auto user=parse_user_id(std::string_view(bytes.data(),bytes.size()));
                if (!user) return std::unexpected("UUID file must contain a canonical UUID");
                users.push_back(*user);
            }
            auto bytes=[](std::span<char const> input) {
                return std::span(reinterpret_cast<std::uint8_t const*>(input.data()),input.size());
            };
            auto table=UserTable::create(users);
            if (!table) return std::unexpected("invalid VLESS users");
            auto credential=tls::ServerCredential::create_file_contents(bytes(std::span{certificate->data(),certificate->size()}),bytes(key->bytes()));
            if (!credential) return std::unexpected("invalid or mismatched TLS credential");
            return ServerProfile(std::move(*credential),std::move(*table));
        }
        // Dynamic TLS credential (ACME or static hot-reload) resolved per handshake.
        [[nodiscard]] static auto load_dynamic(std::shared_ptr<tls::AtomicServerCredential> credential,
            std::span<std::string const> user_paths) -> std::expected<ServerProfile,std::string> {
            if (!credential) return std::unexpected("TLS credential provider unavailable");
            auto loaded=load_users(user_paths);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            loaded->atomic_credential_=std::move(credential);
            return std::move(*loaded);
        }
        // Reality provides its own per-session TLS credential.
        [[nodiscard]] static auto load_users(std::span<std::string const> paths) -> std::expected<ServerProfile,std::string> {
            if (paths.empty()) return std::unexpected("invalid VLESS users");
            std::vector<UserId> users; users.reserve(paths.size());
            struct WipeUsers { std::vector<UserId>& u; ~WipeUsers() { for (auto& id : u) utility::secure_zero(std::span{id}); } } wipe_u{users};
            for (auto const& path:paths) {
                auto content=rulefile::read_private_file(path); if (!content) return std::unexpected("UUID file: "+content.error());
                auto bytes=content->bytes();
                if (!bytes.empty() && bytes.back()=='\n') {
                    bytes=bytes.first(bytes.size()-1);
                    if (!bytes.empty() && bytes.back()=='\r') bytes=bytes.first(bytes.size()-1);
                }
                auto user=parse_user_id(std::string_view(bytes.data(),bytes.size()));
                if (!user) return std::unexpected("UUID file must contain a canonical UUID");
                users.push_back(*user);
            }
            auto table=UserTable::create(users);
            if (!table) return std::unexpected("invalid VLESS users");
            return ServerProfile({},std::move(*table));
        }
        auto set_alpn(std::vector<std::string> alpn) -> void { alpn_=std::move(alpn); }
        auto set_ech_keys(std::shared_ptr<tls::EchServerKeys const> keys) noexcept -> void { ech_keys_=std::move(keys); }
        [[nodiscard]] auto tls_handshake(std::uint64_t now,std::uint64_t deadline,std::shared_ptr<memory::Budget> budget={},std::string_view required_alpn={}) const
            -> std::expected<tls::ServerHandshakeIo,std::string> {
            std::optional<memory::Budget::Reservation> certificate_reservation;
            std::optional<tls::ServerCredential> cloned;
            if (atomic_credential_) {
                auto cur=atomic_credential_->clone_current();
                if (!cur) return std::unexpected("TLS credential unavailable");
                if (budget) {
                    auto size=cur->certificate().size();
                    for (auto const& certificate:cur->chain()) size+=certificate.size()+sizeof(crypto::Bytes);
                    certificate_reservation=memory::Budget::reserve(budget,size);
                    if (!certificate_reservation) return std::unexpected("TLS handshake budget exceeded");
                }
                cloned.emplace(std::move(*cur));
            } else if (credential_) {
                // Reserve before clone allocates. The reservation follows the
                // credential and is released only after its storage is destroyed.
                if (budget) {
                    auto size=credential_->certificate().size();
                    for (auto const& certificate:credential_->chain()) size+=certificate.size()+sizeof(crypto::Bytes);
                    certificate_reservation=memory::Budget::reserve(budget,size);
                    if (!certificate_reservation) return std::unexpected("TLS handshake budget exceeded");
                }
                auto cur=credential_->clone();
                if (!cur) return std::unexpected("cannot retain TLS credential");
                cloned.emplace(std::move(*cur));
            } else {
                return std::unexpected("TLS credential unavailable");
            }
            std::expected<tls::ServerHandshakeIo,tls::ServerHandshakeIoError> handshake=std::unexpected(tls::ServerHandshakeIoError::invalid_state);
            if (!alpn_.empty()) {
                std::vector<std::string_view> prefs;
                prefs.reserve(alpn_.size());
                for (auto const& p:alpn_) prefs.push_back(p);
                handshake=tls::ServerHandshakeIo::create_alpn(std::move(*cloned),now,deadline,prefs,true,tls::ServerCredential::max_certificate_list_size,std::move(budget),std::move(certificate_reservation));
            } else {
                handshake=tls::ServerHandshakeIo::create(std::move(*cloned),now,deadline,required_alpn,tls::ServerCredential::max_certificate_list_size,std::move(budget),std::move(certificate_reservation));
            }
            if (!handshake) return std::unexpected(handshake.error()==tls::ServerHandshakeIoError::budget_exceeded ? "TLS handshake budget exceeded" : "invalid TLS handshake options");
            if (ech_keys_) handshake->set_ech_keys(ech_keys_);
            return std::move(*handshake);
        }
        [[nodiscard]] auto vless_handshake() const -> std::expected<ServerHandshake,std::string> {
            return ServerHandshake::create_shared(users_);
        }
        [[nodiscard]] auto vision_handshake() const -> std::expected<ServerHandshake,std::string> {
            return ServerHandshake::create_vision_shared(users_);
        }
        // The caller supplies an identity already accepted by a handshake.
        [[nodiscard]] auto user_index(UserId const& identity) const noexcept -> std::optional<std::size_t> {
            return users_ ? users_->find(identity) : std::nullopt;
        }
    };
}
