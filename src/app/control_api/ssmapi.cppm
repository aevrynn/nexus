export module control_api.ssmapi;
import containers.flat_hash_map;
import crypto;
import std;
import relay;

export namespace control_api::ssmapi {
    struct UserRecord {
        std::string username;
        std::string u_psk;
        bool enabled = true;
        std::uint64_t uplink_bytes = 0;
        std::uint64_t downlink_bytes = 0;
        std::uint64_t uplink_packets = 0;
        std::uint64_t downlink_packets = 0;
        // Clearing the public interval must not restore the admission quota.
        std::uint64_t cleared_up = 0, cleared_down = 0;
        std::uint64_t byte_quota = 0; // 0 = unlimited
        std::uint32_t tcp_sessions = 0;
        std::uint32_t udp_sessions = 0;

        static auto cleanse_secret(std::string& secret) noexcept -> void {
            if (!secret.empty())
                crypto::cleanse(std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(secret.data()), secret.size()});
            if (auto cap = secret.capacity(); cap > 0) {
                secret.resize(cap, '\0');
                crypto::cleanse(std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(secret.data()), secret.size()});
            }
            secret.clear();
        }

        UserRecord() = default;
        UserRecord(UserRecord const&) = default;

        UserRecord(UserRecord&& other) noexcept
            : username(std::move(other.username)),
              u_psk(std::move(other.u_psk)),
              enabled(other.enabled),
              uplink_bytes(other.uplink_bytes),
              downlink_bytes(other.downlink_bytes),
              uplink_packets(other.uplink_packets),
              downlink_packets(other.downlink_packets),
              cleared_up(other.cleared_up), cleared_down(other.cleared_down),
              byte_quota(other.byte_quota),
              tcp_sessions(other.tcp_sessions),
              udp_sessions(other.udp_sessions) {
            cleanse_secret(other.u_psk);
            other.u_psk.clear();
        }

        auto operator=(UserRecord const& other) -> UserRecord& {
            if (this == &other) return *this;
            UserRecord copy(other);
            *this = std::move(copy);
            return *this;
        }

        auto operator=(UserRecord&& other) noexcept -> UserRecord& {
            if (this == &other) return *this;
            cleanse_secret(u_psk);
            username = std::move(other.username);
            u_psk = std::move(other.u_psk);
            enabled = other.enabled;
            uplink_bytes = other.uplink_bytes;
            downlink_bytes = other.downlink_bytes;
            uplink_packets = other.uplink_packets;
            downlink_packets = other.downlink_packets;
            cleared_up = other.cleared_up;
            cleared_down = other.cleared_down;
            byte_quota = other.byte_quota;
            tcp_sessions = other.tcp_sessions;
            udp_sessions = other.udp_sessions;
            cleanse_secret(other.u_psk);
            other.u_psk.clear();
            return *this;
        }

        ~UserRecord() {
            cleanse_secret(u_psk);
        }
    };

    struct HttpResponse {
        int status = 200;
        std::string json;
    };

    class UserStore {
        mutable std::mutex mutex_;
        std::shared_ptr<relay::ListenerUserDirectory> directory_;
        std::vector<UserRecord> users_;
        containers::FlatHashMap<std::string, std::size_t, containers::FlatStringHash, std::equal_to<>> index_;
        std::atomic<std::uint64_t> revision_{0};
        auto store_user(UserRecord&& user, bool restore_counters) -> std::expected<void, std::string>;
        auto sync_stats_locked() -> void;
        auto stats_locked() const -> std::string;
        auto find_mut(std::string_view name) noexcept -> UserRecord*;
        auto find_const(std::string_view name) const noexcept -> UserRecord const*;
    public:
        UserStore() = default;
        UserStore(UserStore const&) = delete;
        auto operator=(UserStore const&) -> UserStore& = delete;
        UserStore(UserStore&& other) noexcept;
        auto operator=(UserStore&& other) noexcept -> UserStore&;
        ~UserStore();
        [[nodiscard]] auto bind_directory(std::shared_ptr<relay::ListenerUserDirectory> directory)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto upsert_user(UserRecord user) -> std::expected<void, std::string>;
        [[nodiscard]] auto restore_user(UserRecord user) -> std::expected<void, std::string>;
        [[nodiscard]] auto remove_user(std::string_view username) -> bool;
        [[nodiscard]] auto get_user(std::string_view username) const -> std::optional<UserRecord>;
        [[nodiscard]] auto list_users() const -> std::vector<UserRecord>;
        auto record_traffic(std::string_view username, std::uint64_t up_bytes, std::uint64_t down_bytes,
                            std::uint64_t up_packets = 0, std::uint64_t down_packets = 0) -> bool;
        auto set_sessions(std::string_view username, std::uint32_t tcp_sessions, std::uint32_t udp_sessions) -> bool;
        auto sync_stats() -> void;
        [[nodiscard]] auto within_quota(std::string_view username) const noexcept -> bool;
        [[nodiscard]] auto revision() const noexcept -> std::uint64_t { return revision_.load(std::memory_order_acquire); }
        [[nodiscard]] auto render_users_json() const -> std::string;
        [[nodiscard]] auto render_user_json(std::string_view username) const -> std::optional<std::string>;
        [[nodiscard]] auto render_stats_json() const -> std::string;
        [[nodiscard]] auto render_stats_json_with_clear(bool clear) -> std::string;
        [[nodiscard]] auto save_to_file(std::string_view path) const -> std::expected<void, std::string>;
        [[nodiscard]] auto load_from_file(std::string_view path) -> std::expected<std::size_t, std::string>;
    };

    [[nodiscard]] auto handle_http_request(UserStore& store, std::string_view method,
                                           std::string_view target, std::string_view body) -> HttpResponse;
    [[nodiscard]] auto handle_resource(UserStore& store, std::string_view method, std::string_view path,
                                       std::string_view query, std::string_view body) -> HttpResponse;
}
