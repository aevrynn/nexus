module control_api.ssmapi;
import std;
import crypto;
import encoding.base64_key;
import encoding.json;
import glaze;
import relay;

namespace control_api::ssmapi {
    namespace {
        auto cleanse_string(std::string& s) noexcept -> void {
            if (!s.empty()) {
                crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
                s.clear();
            }
        }
    }

    namespace detail {
        struct UserWire {
            std::string username;
            std::string uPSK;
            bool enabled = true;
            std::uint64_t byteQuota = 0;
            ~UserWire() { cleanse_string(uPSK); }
        };
    }

    namespace {
        using detail::UserWire;

        auto valid_username(std::string_view name) noexcept -> bool {
            return !name.empty() && name.size() <= 255 &&
                std::ranges::all_of(name, [](unsigned char c) { return c >= 0x21 && c <= 0x7e && c != '/'; });
        }

        auto sum(std::uint64_t a, std::uint64_t b) noexcept -> std::uint64_t {
            constexpr auto limit = std::numeric_limits<std::uint64_t>::max();
            return a > limit - b ? limit : a + b;
        }

        struct DecodedKey {
            std::array<std::uint8_t, 32> bytes{};
            std::uint8_t size = 0;
            ~DecodedKey() { crypto::cleanse(bytes); }
            auto decode(std::string_view text) noexcept -> bool {
                auto input = std::span(text.data(), text.size());
                if (encoding::decode_key(input, std::span(bytes).first<16>())) size = 16;
                else if (encoding::decode_key(input, bytes)) size = 32;
                else return false;
                return true;
            }
            auto publish(relay::ListenerUserDirectory& directory, UserRecord const& user) const -> void {
                directory.upsert(user.username, std::span(bytes).first(size), user.enabled, user.byte_quota,
                                 sum(user.cleared_up, user.uplink_bytes), sum(user.cleared_down, user.downlink_bytes));
            }
        };

        auto add_traffic(UserRecord& user, std::uint64_t up, std::uint64_t down,
                         std::uint64_t up_packets, std::uint64_t down_packets) noexcept -> void {
            user.uplink_bytes = sum(user.uplink_bytes, up);
            user.downlink_bytes = sum(user.downlink_bytes, down);
            user.uplink_packets = sum(user.uplink_packets, up_packets);
            user.downlink_packets = sum(user.downlink_packets, down_packets);
        }

        auto format_user(UserRecord const& u) -> std::string {
            return std::format(
                "{{\"username\":{},\"enabled\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"uplinkPackets\":{},\"downlinkPackets\":{},\"byteQuota\":{},\"tcpSessions\":{},\"udpSessions\":{}}}",
                encoding::json_quote(u.username), u.enabled ? "true" : "false", u.uplink_bytes, u.downlink_bytes,
                u.uplink_packets, u.downlink_packets, u.byte_quota, u.tcp_sessions, u.udp_sessions);
        }
    }

    UserStore::UserStore(UserStore&& other) noexcept {
        std::lock_guard lock(other.mutex_);
        directory_ = std::move(other.directory_);
        users_ = std::move(other.users_);
        index_ = std::move(other.index_);
        revision_.store(other.revision_.load(std::memory_order_relaxed), std::memory_order_relaxed);
    }

    auto UserStore::operator=(UserStore&& other) noexcept -> UserStore& {
        if (this != &other) {
            std::scoped_lock lock(mutex_, other.mutex_);
            directory_ = std::move(other.directory_);
            for (auto& u : users_) cleanse_string(u.u_psk);
            users_ = std::move(other.users_);
            index_ = std::move(other.index_);
            revision_.store(other.revision_.load(std::memory_order_relaxed), std::memory_order_relaxed);
        }
        return *this;
    }

    UserStore::~UserStore() {
        std::lock_guard lock(mutex_);
        for (auto& u : users_) cleanse_string(u.u_psk);
    }

    auto UserStore::find_mut(std::string_view name) noexcept -> UserRecord* {
        auto it = index_.find(name);
        return it == index_.end() ? nullptr : &users_[it->second];
    }

    auto UserStore::find_const(std::string_view name) const noexcept -> UserRecord const* {
        auto it = index_.find(name);
        return it == index_.end() ? nullptr : &users_[it->second];
    }

    auto UserStore::bind_directory(std::shared_ptr<relay::ListenerUserDirectory> directory)
        -> std::expected<void, std::string> {
        if (!directory) return {};
        std::lock_guard lock(mutex_);
        if (directory_) return std::unexpected("listener user directory is already bound");
        // Validate the entire cache before publishing its first account.
        std::vector<DecodedKey> keys(users_.size());
        for (std::size_t i = 0; i < users_.size(); ++i)
            if (!keys[i].decode(users_[i].u_psk)) return std::unexpected("ssmapi cache contains an invalid ss2022 uPSK");
        for (std::size_t i = 0; i < users_.size(); ++i) keys[i].publish(*directory, users_[i]);
        directory_ = std::move(directory);
        return {};
    }

    auto UserStore::upsert_user(UserRecord user) -> std::expected<void, std::string> {
        return store_user(std::move(user), false);
    }

    auto UserStore::restore_user(UserRecord user) -> std::expected<void, std::string> {
        return store_user(std::move(user), true);
    }

    auto UserStore::store_user(UserRecord&& user, bool restore_counters) -> std::expected<void, std::string> {
        if (!valid_username(user.username) || user.u_psk.empty())
            return std::unexpected("invalid ssmapi username or uPSK");
        std::lock_guard lock(mutex_);
        DecodedKey decoded;
        if (directory_ && !decoded.decode(user.u_psk)) return std::unexpected("invalid ss2022 uPSK");
        if (auto* existing = find_mut(user.username)) {
            // The directory preserves live counters across credential rotations.
            if (directory_) {
                if (!restore_counters) sync_stats_locked();
                decoded.publish(*directory_, user);
            }
            if (restore_counters) {
                *existing = std::move(user);
            } else {
                UserRecord::cleanse_secret(existing->u_psk);
                existing->u_psk = std::move(user.u_psk);
                existing->enabled = user.enabled;
                existing->byte_quota = user.byte_quota;
            }
            revision_.fetch_add(1, std::memory_order_release);
            return {};
        }
        auto idx = users_.size();
        users_.push_back(std::move(user));
        try {
            index_.try_emplace(users_.back().username, idx);
            if (directory_) decoded.publish(*directory_, users_.back());
        } catch (...) {
            index_.erase(users_.back().username);
            cleanse_string(users_.back().u_psk);
            users_.pop_back();
            throw;
        }
        revision_.fetch_add(1, std::memory_order_release);
        return {};
    }

    auto UserStore::remove_user(std::string_view username) -> bool {
        std::lock_guard lock(mutex_);
        auto it = index_.find(username);
        if (it == index_.end()) return false;
        if (directory_) (void)directory_->remove(username);
        auto idx = it->second;
        index_.erase(it);
        // Preserve insertion order in the user list, stats and persisted snapshots.
        users_.erase(users_.begin() + static_cast<std::ptrdiff_t>(idx));
        for (auto i = idx; i < users_.size(); ++i)
            index_.find(users_[i].username)->second = i;
        revision_.fetch_add(1, std::memory_order_release);
        return true;
    }

    auto UserStore::get_user(std::string_view username) const -> std::optional<UserRecord> {
        std::lock_guard lock(mutex_);
        auto const* u = find_const(username);
        if (!u) return std::nullopt;
        return *u;
    }

    auto UserStore::list_users() const -> std::vector<UserRecord> {
        std::lock_guard lock(mutex_);
        return users_;
    }

    auto UserStore::record_traffic(std::string_view username, std::uint64_t up_bytes, std::uint64_t down_bytes,
                                   std::uint64_t up_packets, std::uint64_t down_packets) -> bool {
        std::lock_guard lock(mutex_);
        auto* u = find_mut(username);
        if (!u) return false;
        add_traffic(*u, up_bytes, down_bytes, up_packets, down_packets);
        if (up_bytes || down_bytes || up_packets || down_packets)
            revision_.fetch_add(1, std::memory_order_release);
        return true;
    }

    auto UserStore::sync_stats() -> void {
        std::lock_guard lock(mutex_);
        sync_stats_locked();
    }

    auto UserStore::sync_stats_locked() -> void {
        if (!directory_) return;
        auto current = directory_->snapshot();
        bool dirty = false;
        for (auto const& account : *current) {
            auto* user = find_mut(account->username);
            if (!user) continue;
            auto d = account->consume_deltas();
            user->tcp_sessions = d.tcp_sessions;
            user->udp_sessions = d.udp_sessions;
            if (!(d.up_bytes || d.down_bytes || d.up_packets || d.down_packets)) continue;
            add_traffic(*user, d.up_bytes, d.down_bytes, d.up_packets, d.down_packets);
            dirty = true;
        }
        if (dirty) revision_.fetch_add(1, std::memory_order_release);
    }

    auto UserStore::set_sessions(std::string_view username, std::uint32_t tcp_sessions, std::uint32_t udp_sessions) -> bool {
        std::lock_guard lock(mutex_);
        auto* u = find_mut(username);
        if (!u) return false;
        u->tcp_sessions = tcp_sessions;
        u->udp_sessions = udp_sessions;
        return true;
    }

    auto UserStore::within_quota(std::string_view username) const noexcept -> bool {
        std::lock_guard lock(mutex_);
        auto const* u = find_const(username);
        if (!u || !u->enabled) return false;
        if (u->byte_quota == 0) return true;
        auto used = sum(sum(u->cleared_up, u->cleared_down), sum(u->uplink_bytes, u->downlink_bytes));
        return used < u->byte_quota;
    }

    auto UserStore::render_users_json() const -> std::string {
        std::lock_guard lock(mutex_);
        std::string out = "{\"users\":[";
        for (std::size_t i = 0; i < users_.size(); ++i) {
            if (i > 0) out.push_back(',');
            out += format_user(users_[i]);
        }
        out += "]}";
        return out;
    }

    auto UserStore::render_user_json(std::string_view username) const -> std::optional<std::string> {
        std::lock_guard lock(mutex_);
        auto const* u = find_const(username);
        if (!u) return std::nullopt;
        return format_user(*u);
    }

    auto UserStore::render_stats_json() const -> std::string {
        std::lock_guard lock(mutex_);
        return stats_locked();
    }

    auto UserStore::stats_locked() const -> std::string {
        std::uint64_t up = 0, down = 0, up_pkts = 0, down_pkts = 0;
        std::uint64_t tcp = 0, udp = 0;
        std::string per_user;
        for (std::size_t i = 0; i < users_.size(); ++i) {
            auto const& u = users_[i];
            up = sum(up, u.uplink_bytes); down = sum(down, u.downlink_bytes);
            up_pkts = sum(up_pkts, u.uplink_packets); down_pkts = sum(down_pkts, u.downlink_packets);
            tcp += u.tcp_sessions; udp += u.udp_sessions;
            if (i > 0) per_user.push_back(',');
            per_user += format_user(u);
        }
        return std::format(
            "{{\"userCount\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"uplinkPackets\":{},\"downlinkPackets\":{},\"tcpSessions\":{},\"udpSessions\":{},\"users\":[{}]}}",
            users_.size(), up, down, up_pkts, down_pkts, tcp, udp, per_user);
    }

    auto UserStore::render_stats_json_with_clear(bool clear) -> std::string {
        std::lock_guard lock(mutex_);
        sync_stats_locked();
        auto json = stats_locked();
        if (!clear) return json;
        bool dirty = false;
        for (auto& u : users_) {
            if (!(u.uplink_bytes || u.downlink_bytes || u.uplink_packets || u.downlink_packets)) continue;
            u.cleared_up = sum(u.cleared_up, u.uplink_bytes);
            u.cleared_down = sum(u.cleared_down, u.downlink_bytes);
            u.uplink_bytes = u.downlink_bytes = u.uplink_packets = u.downlink_packets = 0;
            dirty = true;
        }
        if (dirty) revision_.fetch_add(1, std::memory_order_release);
        return json;
    }

    auto handle_http_request(UserStore& store, std::string_view method,
                             std::string_view target, std::string_view body) -> HttpResponse {
        auto q = target.find('?');
        auto path = (q == std::string_view::npos) ? target : target.substr(0, q);
        auto query = (q == std::string_view::npos) ? std::string_view{} : target.substr(q + 1);
        for (std::string_view prefix : {"/v1/ssmapi", "/server/v1"}) {
            if (!path.starts_with(prefix)) continue;
            auto sub = path.substr(prefix.size());
            if (sub.empty() || sub.starts_with('/'))
                return handle_resource(store, method, sub.empty() ? "/" : sub, query, body);
        }
        return {404, "{\"error\":\"not found\"}"};
    }

    auto handle_resource(UserStore& store, std::string_view method, std::string_view sub,
                         std::string_view query, std::string_view body) -> HttpResponse {
        auto has_clear_query = [](std::string_view qs) noexcept -> bool {
            while (!qs.empty()) {
                auto amp = qs.find('&');
                auto part = amp == qs.npos ? qs : qs.substr(0, amp);
                if (part == "clear=true" || part == "clear=1") return true;
                if (amp == qs.npos) break;
                qs.remove_prefix(amp + 1);
            }
            return false;
        };
        if (method == "GET" && sub == "/") return {200, "{\"server\":\"nexus\",\"apiVersion\":\"v1\"}"};
        if (method == "GET" && (sub == "/stats" || sub == "/users")) {
            if (sub == "/stats") return {200, store.render_stats_json_with_clear(has_clear_query(query))};
            store.sync_stats();
            return {200, store.render_users_json()};
        }

        constexpr std::string_view prefix = "/users/";
        auto parse_wire = [&](std::string_view forced_name) -> std::expected<UserRecord, std::string> {
            UserWire wire{};
            if (glaze::read<glaze::opts{.error_on_unknown_keys = false}>(wire, body))
                return std::unexpected("invalid JSON body");
            if (!forced_name.empty()) wire.username = std::string(forced_name);
            UserRecord rec;
            rec.username = std::move(wire.username);
            rec.u_psk = std::move(wire.uPSK);
            rec.enabled = wire.enabled;
            rec.byte_quota = wire.byteQuota;
            UserRecord::cleanse_secret(wire.uPSK);
            wire.uPSK.clear();
            return rec;
        };

        if (method == "POST" && sub == "/users") {
            auto rec = parse_wire({});
            if (!rec) return {400, std::format("{{\"error\":{}}}", encoding::json_quote(rec.error()))};
            auto username = rec->username;
            if (auto r = store.upsert_user(std::move(*rec)); !r)
                return {400, std::format("{{\"error\":{}}}", encoding::json_quote(r.error()))};
            return {201, store.render_user_json(username).value_or("{}")};
        }
        if (sub.starts_with(prefix) && sub.size() > prefix.size()) {
            auto name = sub.substr(prefix.size());
            if (method == "GET") {
                store.sync_stats();
                if (auto u = store.render_user_json(name)) return {200, std::move(*u)};
                return {404, "{\"error\":\"user not found\"}"};
            }
            if (method == "PUT") {
                auto rec = parse_wire(name);
                if (!rec) return {400, std::format("{{\"error\":{}}}", encoding::json_quote(rec.error()))};
                if (auto r = store.upsert_user(std::move(*rec)); !r)
                    return {400, std::format("{{\"error\":{}}}", encoding::json_quote(r.error()))};
                return {200, store.render_user_json(name).value_or("{}")};
            }
            if (method == "DELETE") {
                if (!store.remove_user(name)) return {404, "{\"error\":\"user not found\"}"};
                return {204, {}};
            }
        }
        return {404, "{\"error\":\"not found\"}"};
    }
}
