module control_api.ssmapi_bridge;
import std;
import relay;
import blake3;
import crypto;
import encoding.base64_key;
import encoding.json;
import glaze;
import control_api.ssmapi;

namespace control_api {
    namespace detail {
        struct SsmBridgeWire {
            std::string username;
            std::string uPSK;
            bool enabled = true;
            std::uint64_t byteQuota = 0;
            ~SsmBridgeWire() {
                if (!uPSK.empty()) {
                    crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(uPSK.data()), uPSK.size()));
                    uPSK.clear();
                }
            }
        };
    }
    namespace {
        auto decode_ss2022_psk(std::string_view b64, std::array<std::uint8_t, 32>& key, std::uint8_t& len,
            std::array<std::uint8_t, 16>& hash) noexcept -> bool {
            std::span<char const> in(b64.data(), b64.size());
            if (encoding::decode_key(in, std::span(key).first<16>())) len = 16;
            else if (encoding::decode_key(in, std::span(key).first<32>())) len = 32;
            else return false;
            struct HashGuard {
                blake3::blake3_hasher h{};
                ~HashGuard() { crypto::cleanse(std::span{reinterpret_cast<std::uint8_t*>(&h), sizeof(h)}); }
            } hg;
            blake3::blake3_hasher_init(&hg.h);
            blake3::blake3_hasher_update(&hg.h, key.data(), len);
            blake3::blake3_hasher_finalize(&hg.h, hash.data(), hash.size());
            return true;
        }
    }

    auto SsmApiBridge::sync_stats() -> void {
        if (!users_) return;
        users_->drain_stats([&](std::string_view name, relay::ShadowsocksDynamicUser::StatDelta const& d) {
            if (d.up_bytes || d.down_bytes || d.up_packets || d.down_packets)
                (void)store_.record_traffic(name, d.up_bytes, d.down_bytes, d.up_packets, d.down_packets);
            (void)store_.set_sessions(name, d.tcp_sessions, d.udp_sessions);
        });
    }

    auto SsmApiBridge::sync_directory_from_store() -> void {
        if (!users_) return;
        auto listed = store_.list_users();
        struct KeyWipe { std::array<std::uint8_t, 32> k{}; ~KeyWipe() { crypto::cleanse(k); } } kw;
        for (auto& rec : listed) {
            std::uint8_t klen = 0;
            std::array<std::uint8_t, 16> khash{};
            if (decode_ss2022_psk(rec.u_psk, kw.k, klen, khash)) {
                users_->upsert(rec.username, std::span(kw.k.data(), klen), khash, rec.enabled,
                    rec.byte_quota, rec.uplink_bytes, rec.downlink_bytes);
            }
        }
    }

    SsmApiBridge::SsmApiBridge() noexcept = default;
    SsmApiBridge::~SsmApiBridge() { flush_cache(); }
    SsmApiBridge::SsmApiBridge(SsmApiBridge&& other) noexcept
        : store_(std::move(other.store_)), users_(std::move(other.users_)),
          cache_path_(std::move(other.cache_path_)), cache_save_interval_(other.cache_save_interval_),
          last_save_(other.last_save_), last_saved_hash_(other.last_saved_hash_) {
        other.cache_path_.clear();
    }
    auto SsmApiBridge::operator=(SsmApiBridge&& other) noexcept -> SsmApiBridge& {
        if (this != &other) {
            flush_cache();
            store_ = std::move(other.store_);
            users_ = std::move(other.users_);
            cache_path_ = std::move(other.cache_path_);
            cache_save_interval_ = other.cache_save_interval_;
            last_save_ = other.last_save_;
            last_saved_hash_ = other.last_saved_hash_;
            other.cache_path_.clear();
        }
        return *this;
    }

    auto SsmApiBridge::configure_cache(std::string cache_path, std::uint32_t save_interval_ms)
        -> std::expected<void, std::string> {
        cache_path_ = std::move(cache_path);
        cache_save_interval_ = std::chrono::milliseconds(std::max<std::uint32_t>(save_interval_ms, 1000u));
        last_save_ = std::chrono::steady_clock::now();
        if (cache_path_.empty()) return {};
        auto loaded = store_.load_from_file(cache_path_);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        sync_directory_from_store();
        last_saved_hash_ = std::hash<std::string>{}(store_.render_stats_json());
        return {};
    }

    auto SsmApiBridge::attach_users(std::shared_ptr<relay::ShadowsocksUserDirectory> users) noexcept -> void {
        users_ = std::move(users);
        try { sync_directory_from_store(); } catch (...) {}
    }

    auto SsmApiBridge::maybe_save_cache() noexcept -> void {
        if (cache_path_.empty()) return;
        auto const now = std::chrono::steady_clock::now();
        if (now - last_save_ < cache_save_interval_) return;
        last_save_ = now;
        try {
            sync_stats();
            auto sig = std::hash<std::string>{}(store_.render_stats_json());
            if (sig != last_saved_hash_) {
                if (store_.save_to_file(cache_path_)) last_saved_hash_ = sig;
            }
        } catch (...) {}
    }

    auto SsmApiBridge::flush_cache() noexcept -> void {
        if (cache_path_.empty()) return;
        try {
            sync_stats();
            auto sig = std::hash<std::string>{}(store_.render_stats_json());
            if (sig != last_saved_hash_) {
                if (store_.save_to_file(cache_path_)) last_saved_hash_ = sig;
            }
        } catch (...) {}
    }

    auto SsmApiBridge::dispatch(std::string_view prefix, std::string_view method,
        std::string_view target, std::string_view body) -> std::optional<std::pair<int, std::string>> {
        if (prefix.empty()) return std::nullopt;
        auto q = target.find('?');
        auto path = q == std::string_view::npos ? target : target.substr(0, q);
        auto query = q == std::string_view::npos ? std::string_view{} : target.substr(q);
        std::string_view rest;
        if (path == "/server/v1" || path.starts_with("/server/v1/")) {
            rest = path.substr(10);
        } else if (path.starts_with(prefix)) {
            rest = path.substr(prefix.size());
            if (!rest.empty() && !rest.starts_with('/')) return std::nullopt;
            if (rest == "/server/v1" || rest.starts_with("/server/v1/")) rest = rest.substr(10);
        } else {
            return std::nullopt;
        }
        std::string rewritten = "/v1/ssmapi";
        rewritten += rest;
        std::string rewritten_with_query = rewritten;
        rewritten_with_query += query;
        constexpr std::string_view uprefix = "/v1/ssmapi/users/";
        struct KeyWipe { std::array<std::uint8_t, 32> k{}; ~KeyWipe() { crypto::cleanse(k); } } kw;
        std::uint8_t klen = 0;
        std::array<std::uint8_t, 16> khash{};
        std::string prechecked_name;
        bool has_key = false;
        bool is_write = (method == "POST" && rewritten == "/v1/ssmapi/users") ||
            (method == "PUT" && rewritten.starts_with(uprefix) && rewritten.size() > uprefix.size());
        if (users_ && is_write) {
            detail::SsmBridgeWire wire{};
            if (glaze::read<glaze::opts{.error_on_unknown_keys = false}>(wire, body))
                return std::pair{400, std::string("{\"error\":\"invalid JSON body\"}")};
            if (!decode_ss2022_psk(wire.uPSK, kw.k, klen, khash))
                return std::pair{400, std::string("{\"error\":\"invalid ss2022 uPSK\"}")};
            prechecked_name = method == "PUT" ? rewritten.substr(uprefix.size()) : wire.username;
            has_key = true;
        }
        if (method == "GET" || method == "PUT") sync_stats();
        auto res = ssmapi::handle_http_request(store_, method, rewritten_with_query, body);
        if (users_) {
            if (method == "DELETE" && res.status == 204 && rewritten.starts_with(uprefix) && rewritten.size() > uprefix.size()) {
                (void)users_->remove(rewritten.substr(uprefix.size()));
            } else if ((method == "POST" || method == "PUT") && (res.status == 200 || res.status == 201)) {
                sync_stats();
                auto name_it = !prechecked_name.empty() ? std::string_view(prechecked_name) :
                    (rewritten.starts_with(uprefix) ? std::string_view(rewritten).substr(uprefix.size()) : std::string_view{});
                std::optional<ssmapi::UserRecord> rec;
                if (!name_it.empty()) rec = store_.get_user(name_it);
                else {
                    auto listed = store_.list_users();
                    for (auto& u : listed) {
                        if (!rec && res.json.contains("\"username\":" + encoding::json_quote(u.username))) rec = std::move(u);
                    }
                }
                if (rec) {
                    if (has_key || decode_ss2022_psk(rec->u_psk, kw.k, klen, khash)) {
                        users_->upsert(rec->username, std::span(kw.k.data(), klen), khash, rec->enabled,
                            rec->byte_quota, rec->uplink_bytes, rec->downlink_bytes);
                    }
                }
            }
        }
        return std::pair{res.status, std::move(res.json)};
    }

    auto ssmapi_available() noexcept -> bool { return true; }
}
