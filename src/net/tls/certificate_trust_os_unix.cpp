module;
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

module tls.certificate_trust;
import containers.flat_hash_map;
import crypto;
import platform.ip_address;
import platform.platform_defaults;
import std;

namespace tls {
    namespace {
        struct StatKey {
            std::uint64_t dev = 0, ino = 0, size = 0;
            std::int64_t mtime_sec = 0, mtime_nsec = 0, ctime_sec = 0, ctime_nsec = 0;
            auto operator<=>(StatKey const&) const = default;
            auto operator==(StatKey const&) const -> bool = default;
        };
        struct StatKeyHash {
            auto operator()(StatKey const& k) const noexcept -> std::size_t {
                std::size_t h = std::hash<std::uint64_t>{}(k.dev);
                auto mix = [&](std::uint64_t v) noexcept { h ^= std::hash<std::uint64_t>{}(v) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2); };
                mix(k.ino); mix(k.size); mix(static_cast<std::uint64_t>(k.mtime_sec)); mix(static_cast<std::uint64_t>(k.mtime_nsec)); mix(static_cast<std::uint64_t>(k.ctime_sec)); mix(static_cast<std::uint64_t>(k.ctime_nsec));
                return h;
            }
        };
        struct DigestHash { auto operator()(std::array<std::uint8_t, 32> const& d) const noexcept -> std::size_t { std::size_t v = 0; std::memcpy(&v, d.data(), sizeof(v)); return v; } };
        struct StatEntry { std::weak_ptr<TrustAnchors const> anchors; std::array<std::uint8_t, 32> sha256{}; bool had_duplicates = false; };
        struct ContentEntry { std::weak_ptr<TrustAnchors const> anchors; bool had_duplicates = false; };
        struct DirCacheStamp {
            std::string dir, rem_dir; StatKey dir_st{}, rem_st{}; bool has_dir = false, has_rem = false, has_recent = false;
            std::array<std::uint8_t, 32> entries_sha{};
            auto operator==(DirCacheStamp const&) const -> bool = default;
        };
        struct TrustBundleCache {
            static constexpr std::size_t kPinnedSlots = 4;
            std::mutex mutex;
            containers::FlatHashMap<StatKey, StatEntry, StatKeyHash> by_stat;
            containers::FlatHashMap<std::array<std::uint8_t, 32>, ContentEntry, DigestHash> by_content;
            std::array<SharedTrustAnchors, kPinnedSlots> recent_pins{};
            SharedTrustAnchors os_system_pin;
            DirCacheStamp os_dir_stamp{};
            auto pin_recent(SharedTrustAnchors const& value) noexcept -> void {
                if (!value) return;
                std::size_t pos = kPinnedSlots - 1;
                for (std::size_t i = 0; i < kPinnedSlots; ++i) if (recent_pins[i].get() == value.get()) { pos = i; break; }
                for (std::size_t i = pos; i > 0; --i) recent_pins[i] = std::move(recent_pins[i - 1]);
                recent_pins[0] = value;
            }
            auto prune_if_needed() -> void {
                if (by_stat.size() > 64) containers::erase_if(by_stat, [](auto const& kv) { return kv.second.anchors.expired(); });
                if (by_content.size() > 64) containers::erase_if(by_content, [](auto const& kv) { return kv.second.anchors.expired(); });
            }
        };
        auto trust_cache() -> TrustBundleCache& { static TrustBundleCache cache; return cache; }
        auto read_regular_fd(int fd) -> std::expected<std::string, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304;
            std::string bytes; std::array<char, 8192> chunk{};
            while (true) {
                auto n = ::read(fd, chunk.data(), chunk.size());
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return std::unexpected(TrustBundleError::io_error);
                if (!n) break;
                if (static_cast<std::size_t>(n) > max_bytes - bytes.size()) return std::unexpected(TrustBundleError::limit_exceeded);
                bytes.append(chunk.data(), static_cast<std::size_t>(n));
            }
            return bytes;
        }
        auto stat_key_from(struct stat const& st) noexcept -> StatKey {
            StatKey key{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(st.st_size)};
            key.mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec); key.mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
            key.ctime_sec = static_cast<std::int64_t>(st.st_ctim.tv_sec); key.ctime_nsec = static_cast<std::int64_t>(st.st_ctim.tv_nsec);
            return key;
        }
        auto is_small_and_recent(StatKey const& key, bool ignore_size = false) noexcept -> bool {
            if (!ignore_size && key.size > 16384) return false;
            auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            auto diff = [](std::int64_t a, std::int64_t b) noexcept -> std::int64_t { return a >= b ? (a - b) : (b - a); };
            return diff(now_sec, key.mtime_sec) <= 2 || diff(now_sec, key.ctime_sec) <= 2;
        }
        auto load_shared_file(std::string_view path, bool skip_duplicates) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            if (path.empty() || path.find('\0') != std::string_view::npos) return std::unexpected(TrustBundleError::invalid_input);
            std::string name(path); int fd = ::open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) return std::unexpected(TrustBundleError::io_error);
            struct Fd { int value; ~Fd() { ::close(value); } } guard{fd};
            struct stat st{}; if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return std::unexpected(TrustBundleError::io_error);
            auto const skey = stat_key_from(st); auto& cache = trust_cache();
            SharedTrustAnchors stat_hit; std::array<std::uint8_t, 32> stat_sha256{}; bool stat_matched = false;
            { std::lock_guard lock(cache.mutex);
              if (auto it = cache.by_stat.find(skey); it != cache.by_stat.end())
                  if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) { stat_hit = std::move(locked); stat_sha256 = it->second.sha256; stat_matched = true; cache.pin_recent(stat_hit); } }
            if (stat_matched && !is_small_and_recent(skey)) return stat_hit;
            auto bytes = read_regular_fd(fd); if (!bytes) return std::unexpected(bytes.error());
            auto digest = crypto::digest(crypto::Hash::sha256, std::span(reinterpret_cast<std::uint8_t const*>(bytes->data()), bytes->size()));
            if (!digest || digest->size() != 32) return std::unexpected(TrustBundleError::io_error);
            std::array<std::uint8_t, 32> sha256{}; std::ranges::copy(*digest, sha256.begin());
            if (stat_matched && sha256 == stat_sha256) return stat_hit;
            auto lookup_content = [&]() -> SharedTrustAnchors {
                if (auto it = cache.by_content.find(sha256); it != cache.by_content.end())
                    if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) { cache.by_stat[skey] = StatEntry{locked, sha256, it->second.had_duplicates}; cache.pin_recent(locked); cache.prune_if_needed(); return locked; }
                return {};
            };
            { std::lock_guard lock(cache.mutex); if (auto hit = lookup_content()) return hit; }
            auto parsed = detail::parse_trust_bundle_raw(*bytes, skip_duplicates); if (!parsed) return std::unexpected(parsed.error());
            auto created = make_shared_trust_anchors(std::move(parsed->certificates)); bool const had_dups = parsed->had_duplicates;
            std::lock_guard lock(cache.mutex);
            if (auto hit = lookup_content()) return hit;
            cache.by_content[sha256] = ContentEntry{created, had_dups}; cache.by_stat[skey] = StatEntry{created, sha256, had_dups}; cache.pin_recent(created); cache.prune_if_needed(); return created;
        }
        auto stat_dir_key(std::string_view dir, StatKey& out) noexcept -> bool { struct stat st{}; if (dir.empty() || ::stat(std::string(dir).c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false; out = stat_key_from(st); return true; }
        auto android_removed_certs_dir(std::string_view dir) -> std::string {
            if (dir != "/apex/com.android.conscrypt/cacerts" && dir != "/system/etc/security/cacerts") return {};
            std::string p = "/data/misc/user/" + std::to_string(static_cast<unsigned long>(::getuid() / 100000u)) + "/cacerts-removed", fb = "/data/misc/keychain/cacerts-removed";
            std::error_code ec; return (!std::filesystem::is_directory(p, ec) && std::filesystem::is_directory(fb, ec)) ? fb : p;
        }
        auto extract_certs_from_bytes(std::string_view sv, std::vector<std::vector<std::uint8_t>>& out, std::size_t& total, std::size_t max_count, std::size_t max_bytes, std::vector<std::vector<std::uint8_t>> const* blocked) -> void {
            constexpr std::string_view begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
            for (std::size_t bpos = 0; !sv.empty() && out.size() < max_count; sv.remove_prefix(bpos)) {
                bpos = sv.find(begin); if (bpos == std::string_view::npos) break;
                auto epos = sv.find(end, bpos + begin.size()); if (epos == std::string_view::npos) break;
                if (auto parsed = detail::parse_trust_bundle_raw(sv.substr(bpos, epos + end.size() - bpos), true))
                    for (auto& der : parsed->certificates) {
                        if (out.size() >= max_count || der.size() > max_bytes - total) break;
                        if (blocked && std::ranges::find(*blocked, der) != blocked->end()) continue;
                        if (std::ranges::find(out, der) == out.end()) { total += der.size(); out.push_back(std::move(der)); }
                    }
                bpos = epos + end.size();
            }
        }
        auto read_dir_regular_file(std::filesystem::path const& p) -> std::optional<std::string> {
            int fd = ::open(p.string().c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); if (fd < 0) return std::nullopt;
            struct Fd { int v; ~Fd() { ::close(v); } } guard{fd};
            struct stat st{}; if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return std::nullopt;
            auto bytes = read_regular_fd(fd); return bytes ? std::optional(std::move(*bytes)) : std::nullopt;
        }
        auto load_shared_cert_dir(std::string_view dir, std::string_view removed_dir) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304, max_count = 1024; std::error_code ec;
            if (dir.empty() || !std::filesystem::is_directory(std::filesystem::path(dir), ec)) return std::unexpected(TrustBundleError::io_error);
            std::vector<std::string> removed_names; std::vector<std::vector<std::uint8_t>> removed_ders;
            if (!removed_dir.empty() && std::filesystem::is_directory(std::filesystem::path(removed_dir), ec)) {
                std::size_t rtotal = 0, rscanned = 0;
                for (std::filesystem::directory_iterator it(std::filesystem::path(removed_dir), ec), end_it; !ec && it != end_it && rscanned < 2048 && removed_ders.size() < max_count; it.increment(ec)) {
                    if (!it->is_regular_file(ec)) continue;
                    ++rscanned; removed_names.push_back(it->path().filename().string());
                    auto bytes = read_dir_regular_file(it->path()); if (!bytes || bytes->empty()) continue;
                    std::size_t before = removed_ders.size(); extract_certs_from_bytes(*bytes, removed_ders, rtotal, max_count, max_bytes, nullptr);
                    if (removed_ders.size() == before && bytes->size() <= 1048576 && bytes->size() <= max_bytes - rtotal) {
                        std::vector<std::uint8_t> raw(bytes->begin(), bytes->end());
                        if (std::ranges::find(removed_ders, raw) == removed_ders.end()) { rtotal += raw.size(); removed_ders.push_back(std::move(raw)); }
                    }
                }
            }
            std::vector<std::vector<std::uint8_t>> result; std::size_t total = 0, files_scanned = 0;
            for (std::filesystem::directory_iterator it(std::filesystem::path(dir), ec), end_it; !ec && it != end_it && files_scanned < 2048 && result.size() < max_count; it.increment(ec)) {
                if (!it->is_regular_file(ec)) continue;
                ++files_scanned; if (std::ranges::find(removed_names, it->path().filename().string()) != removed_names.end()) continue;
                if (auto bytes = read_dir_regular_file(it->path())) extract_certs_from_bytes(*bytes, result, total, max_count, max_bytes, &removed_ders);
            }
            if (result.empty()) return std::unexpected(TrustBundleError::io_error);
            return make_shared_trust_anchors(std::move(result));
        }
    }

    namespace detail {
        auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
            return std::unexpected(TrustBundleError::io_error);
        }

        auto os_delegated_trust_fingerprint() -> std::optional<std::array<std::uint8_t, 32>> {
            return std::nullopt;
        }

        auto verify_server_certificate_chain_os(std::span<std::span<std::uint8_t const> const>, PeerNameKind,
                                                std::span<std::uint8_t const>, std::int64_t)
            -> std::expected<std::vector<std::vector<std::uint8_t>>, CertificateTrustError> {
            return std::unexpected(CertificateTrustError::verification_failed);
        }
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> {
        return load_shared_file(path, false);
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/')
            if (auto loaded = load_shared_file(env, true)) return loaded;
        auto load_dirs = [&]() -> std::expected<SharedTrustAnchors, TrustBundleError> {
            struct EntryStamp { std::uint8_t tag; std::string name; StatKey st; auto operator<=>(EntryStamp const&) const = default; };
            auto make_stamp = [&](std::string_view d) {
                DirCacheStamp st{std::string(d), android_removed_certs_dir(d)};
                st.has_dir = stat_dir_key(st.dir, st.dir_st); st.has_rem = stat_dir_key(st.rem_dir, st.rem_st);
                if (!st.has_dir) return st;
                std::vector<EntryStamp> items;
                auto scan = [&](std::uint8_t tag, std::string_view p) {
                    if (p.empty()) return;
                    std::error_code ec; std::size_t n = 0;
                    for (std::filesystem::directory_iterator it(std::filesystem::path(p), ec), e; !ec && it != e && n < 2048; it.increment(ec)) {
                        if (!it->is_regular_file(ec)) continue;
                        ++n; struct stat fst{}; auto fp = it->path().string();
                        if (::stat(fp.c_str(), &fst) != 0) { st.has_recent = true; continue; }
                        if (!S_ISREG(fst.st_mode)) continue;
                        auto sk = stat_key_from(fst); if (is_small_and_recent(sk, true)) st.has_recent = true;
                        items.push_back({tag, it->path().filename().string(), sk});
                    }
                    if (ec || n >= 2048) st.has_recent = true;
                };
                scan('D', st.dir); if (st.has_rem) scan('R', st.rem_dir);
                std::sort(items.begin(), items.end());
                auto ctx = crypto::DigestContext::create(crypto::Hash::sha256);
                if (!ctx) { st.has_recent = true; return st; }
                for (auto const& it : items) {
                    auto len = static_cast<std::uint64_t>(it.name.size());
                    auto u8span = [](void const* p, std::size_t sz) { return std::span<std::uint8_t const>(static_cast<std::uint8_t const*>(p), sz); };
                    if (!ctx->update(std::span(&it.tag, 1)) || !ctx->update(u8span(&len, sizeof(len))) ||
                        (!it.name.empty() && !ctx->update(u8span(it.name.data(), it.name.size()))) ||
                        !ctx->update(u8span(&it.st, sizeof(it.st)))) { st.has_recent = true; return st; }
                }
                auto sum = ctx->snapshot();
                if (!sum || sum->size() != 32) st.has_recent = true; else std::ranges::copy(*sum, st.entries_sha.begin());
                return st;
            };
            auto try_dir = [&](std::string_view d) -> std::optional<SharedTrustAnchors> {
                auto stamp = make_stamp(d); if (!stamp.has_dir) return std::nullopt;
                auto& cache = trust_cache();
                if (!stamp.has_recent && !is_small_and_recent(stamp.dir_st, true) && (!stamp.has_rem || !is_small_and_recent(stamp.rem_st, true))) {
                    std::lock_guard lock(cache.mutex); if (cache.os_system_pin && cache.os_dir_stamp == stamp) return cache.os_system_pin;
                }
                auto loaded = load_shared_cert_dir(stamp.dir, stamp.rem_dir); if (!loaded) return std::nullopt;
                std::lock_guard lock(cache.mutex); cache.os_dir_stamp = std::move(stamp); cache.os_system_pin = *loaded; return cache.os_system_pin;
            };
            if (char const* env_dir = std::getenv("SSL_CERT_DIR"); env_dir && env_dir[0] == '/') if (auto hit = try_dir(env_dir)) return *hit;
            for (std::string_view d : {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"}) if (auto hit = try_dir(d)) return *hit;
            return std::unexpected(TrustBundleError::io_error);
        };
        bool prefer_cert_dirs = platform::host_os_name() == "android";
#ifdef NEXUS_ANDROID_SIDECAR
        prefer_cert_dirs = true;
#endif
        if (prefer_cert_dirs) {
            if (auto loaded = load_dirs()) return loaded;
        }
        for (std::string_view path : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"})
            if (auto loaded = load_shared_file(path, true); loaded && !(*loaded)->certificates.empty()) return loaded;
        if (!prefer_cert_dirs) {
            if (auto loaded = load_dirs()) return loaded;
        }
        return std::unexpected(TrustBundleError::io_error);
    }

    auto load_trust_bundle(std::string_view path) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_trust_bundle(path);
        return loaded ? std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>((*loaded)->certificates) : std::unexpected(loaded.error());
    }

    auto load_system_trust_bundle() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_system_trust_bundle();
        if (!loaded) return std::unexpected(loaded.error());
        if (!(*loaded)->certificates.empty()) return (*loaded)->certificates;
        return detail::load_os_system_trust_bundle_raw();
    }
}
