module control_api.ssmapi;
import std;
import crypto;
import encoding.json;
import glaze;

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

        auto format_user(UserRecord const& u) -> std::string {
            return std::format(
                "{{\"username\":{},\"enabled\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"uplinkPackets\":{},\"downlinkPackets\":{},\"byteQuota\":{},\"tcpSessions\":{},\"udpSessions\":{}}}",
                encoding::json_quote(u.username), u.enabled ? "true" : "false", u.uplink_bytes, u.downlink_bytes,
                u.uplink_packets, u.downlink_packets, u.byte_quota, u.tcp_sessions, u.udp_sessions);
        }
    }

    UserStore::UserStore(UserStore&& other) noexcept {
        std::lock_guard lock(other.mutex_);
        users_ = std::move(other.users_);
        index_ = std::move(other.index_);
        revision_.store(other.revision_.load(std::memory_order_relaxed), std::memory_order_relaxed);
    }

    auto UserStore::operator=(UserStore&& other) noexcept -> UserStore& {
        if (this != &other) {
            std::scoped_lock lock(mutex_, other.mutex_);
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

    auto UserStore::upsert_user(UserRecord user) -> std::expected<void, std::string> {
        if (!valid_username(user.username) || user.u_psk.empty()) {
            cleanse_string(user.u_psk);
            return std::unexpected("invalid ssmapi username or uPSK");
        }
        std::lock_guard lock(mutex_);
        if (auto* existing = find_mut(user.username)) {
            cleanse_string(existing->u_psk);
            existing->u_psk = std::move(user.u_psk);
            existing->enabled = user.enabled;
            existing->byte_quota = user.byte_quota;
            revision_.fetch_add(1, std::memory_order_release);
            return {};
        }
        auto idx = users_.size();
        users_.push_back(std::move(user));
        try {
            index_.try_emplace(users_.back().username, idx);
        } catch (...) {
            cleanse_string(users_.back().u_psk);
            users_.pop_back();
            throw;
        }
        revision_.fetch_add(1, std::memory_order_release);
        return {};
    }

    auto UserStore::restore_user(UserRecord user) -> std::expected<void, std::string> {
        if (!valid_username(user.username) || user.u_psk.empty()) {
            cleanse_string(user.u_psk);
            return std::unexpected("invalid ssmapi username or uPSK");
        }
        std::lock_guard lock(mutex_);
        if (auto* existing = find_mut(user.username)) {
            cleanse_string(existing->u_psk);
            *existing = std::move(user);
            revision_.fetch_add(1, std::memory_order_release);
            return {};
        }
        auto idx = users_.size();
        users_.push_back(std::move(user));
        try {
            index_.try_emplace(users_.back().username, idx);
        } catch (...) {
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
        auto idx = it->second;
        auto last = users_.size() - 1;
        cleanse_string(users_[idx].u_psk);
        index_.erase(it);
        if (idx != last) {
            users_[idx] = std::move(users_[last]);
            index_.find(users_[idx].username)->second = idx;
        }
        users_.pop_back();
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
        auto sat_add = [](std::uint64_t& dst, std::uint64_t delta) noexcept {
            constexpr auto max_v = std::numeric_limits<std::uint64_t>::max();
            dst = (dst > max_v - delta) ? max_v : (dst + delta);
        };
        std::lock_guard lock(mutex_);
        auto* u = find_mut(username);
        if (!u) return false;
        sat_add(u->uplink_bytes, up_bytes);
        sat_add(u->downlink_bytes, down_bytes);
        sat_add(u->uplink_packets, up_packets);
        sat_add(u->downlink_packets, down_packets);
        if (up_bytes || down_bytes || up_packets || down_packets)
            revision_.fetch_add(1, std::memory_order_release);
        return true;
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
        return u->uplink_bytes < u->byte_quota &&
               u->downlink_bytes < (u->byte_quota - u->uplink_bytes);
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
        std::uint64_t up = 0, down = 0, up_pkts = 0, down_pkts = 0;
        std::uint64_t tcp = 0, udp = 0;
        std::string per_user;
        for (std::size_t i = 0; i < users_.size(); ++i) {
            auto const& u = users_[i];
            up += u.uplink_bytes; down += u.downlink_bytes;
            up_pkts += u.uplink_packets; down_pkts += u.downlink_packets;
            tcp += u.tcp_sessions; udp += u.udp_sessions;
            if (i > 0) per_user.push_back(',');
            per_user += format_user(u);
        }
        return std::format(
            "{{\"userCount\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"uplinkPackets\":{},\"downlinkPackets\":{},\"tcpSessions\":{},\"udpSessions\":{},\"users\":[{}]}}",
            users_.size(), up, down, up_pkts, down_pkts, tcp, udp, per_user);
    }

    auto UserStore::render_stats_json_with_clear(bool clear) -> std::string {
        if (!clear) return render_stats_json();
        std::lock_guard lock(mutex_);
        std::uint64_t up = 0, down = 0, up_pkts = 0, down_pkts = 0;
        std::uint64_t tcp = 0, udp = 0;
        std::string per_user;
        for (std::size_t i = 0; i < users_.size(); ++i) {
            auto& u = users_[i];
            up += u.uplink_bytes; down += u.downlink_bytes;
            up_pkts += u.uplink_packets; down_pkts += u.downlink_packets;
            tcp += u.tcp_sessions; udp += u.udp_sessions;
            if (i > 0) per_user.push_back(',');
            per_user += format_user(u);
            u.uplink_bytes = 0;
            u.downlink_bytes = 0;
            u.uplink_packets = 0;
            u.downlink_packets = 0;
        }
        if (up || down || up_pkts || down_pkts)
            revision_.fetch_add(1, std::memory_order_release);
        return std::format(
            "{{\"userCount\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"uplinkPackets\":{},\"downlinkPackets\":{},\"tcpSessions\":{},\"udpSessions\":{},\"users\":[{}]}}",
            users_.size(), up, down, up_pkts, down_pkts, tcp, udp, per_user);
    }

    auto handle_http_request(UserStore& store, std::string_view method,
                             std::string_view target, std::string_view body) -> HttpResponse {
        auto q = target.find('?');
        auto path = (q == std::string_view::npos) ? target : target.substr(0, q);
        auto query = (q == std::string_view::npos) ? std::string_view{} : target.substr(q + 1);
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
        std::string_view sub;
        if (path == "/v1/ssmapi" || path == "/v1/ssmapi/") sub = "/";
        else if (path.starts_with("/v1/ssmapi/")) sub = path.substr(10);
        else if (path == "/server/v1" || path == "/server/v1/") sub = "/";
        else if (path.starts_with("/server/v1/")) sub = path.substr(10);
        else return {404, "{\"error\":\"not found\"}"};

        if (method == "GET" && sub == "/") return {200, "{\"server\":\"nexus\",\"apiVersion\":\"v1\"}"};
        if (method == "GET" && sub == "/stats") return {200, store.render_stats_json_with_clear(has_clear_query(query))};
        if (method == "GET" && sub == "/users") return {200, store.render_users_json()};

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
                if (auto u = store.render_user_json(name)) return {200, *u};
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
