module control_api.ssmapi;
import std;
import crypto;
import encoding.json;
import glaze;
import platform.os_fs;
import rulefile;

namespace control_api::ssmapi {
    namespace cache_detail {
        struct CachedUserWire {
            std::string username;
            std::string uPSK;
            bool enabled = true;
            std::uint64_t uplinkBytes = 0;
            std::uint64_t downlinkBytes = 0;
            std::uint64_t uplinkPackets = 0;
            std::uint64_t downlinkPackets = 0;
            std::uint64_t byteQuota = 0;
            std::uint64_t clearedUplinkBytes = 0;
            std::uint64_t clearedDownlinkBytes = 0;
            ~CachedUserWire() { UserRecord::cleanse_secret(uPSK); }
        };

        struct CachedStoreWire {
            std::uint32_t version = 1;
            std::vector<CachedUserWire> users;
        };

        struct WipeString {
            std::string& s;
            ~WipeString() { UserRecord::cleanse_secret(s); }
        };
    }

    auto UserStore::save_to_file(std::string_view path) const -> std::expected<void, std::string> {
        if (path.empty()) return {};
        std::filesystem::path p(path);
        if (auto parent = p.parent_path(); !parent.empty()) {
            if (auto ok = platform::ensure_private_directory(parent); !ok)
                return std::unexpected("ssmapi cache dir: " + ok.error());
        }
        std::string out;
        cache_detail::WipeString wipe{out};
        {
            std::lock_guard lock(mutex_);
            out.reserve(64 + users_.size() * 192);
            out += "{\"version\":1,\"users\":[";
            for (std::size_t i = 0; i < users_.size(); ++i) {
                auto const& u = users_[i];
                if (i > 0) out.push_back(',');
                out += std::format(
                    "{{\"username\":{},\"uPSK\":{},\"enabled\":{},\"uplinkBytes\":{},\"downlinkBytes\":{},\"uplinkPackets\":{},\"downlinkPackets\":{},\"byteQuota\":{}",
                    encoding::json_quote(u.username), encoding::json_quote(u.u_psk),
                    u.enabled ? "true" : "false", u.uplink_bytes, u.downlink_bytes,
                    u.uplink_packets, u.downlink_packets, u.byte_quota);
                if (u.cleared_up || u.cleared_down)
                    out += std::format(R"(,"clearedUplinkBytes":{},"clearedDownlinkBytes":{})", u.cleared_up, u.cleared_down);
                out.push_back('}');
            }
            out += "]}\n";
        }
        return rulefile::replace_file(path, out);
    }

    auto UserStore::load_from_file(std::string_view path) -> std::expected<std::size_t, std::string> {
        if (path.empty()) return 0;
        std::error_code ec;
        if (!std::filesystem::exists(std::filesystem::path(path), ec)) {
            if (ec) return std::unexpected("ssmapi cache status: " + ec.message());
            return 0;
        }
        auto raw = rulefile::read_private_file(path);
        if (!raw) return std::unexpected("ssmapi cache read: " + raw.error());
        std::string_view view(raw->bytes().data(), raw->bytes().size());
        cache_detail::CachedStoreWire wire{};
        if (glaze::read<glaze::opts{.error_on_unknown_keys = false}>(wire, view))
            return std::unexpected("ssmapi cache contains malformed JSON");
        std::size_t loaded = 0;
        for (auto& u : wire.users) {
            UserRecord rec;
            rec.username = std::move(u.username);
            rec.u_psk = std::move(u.uPSK);
            rec.enabled = u.enabled;
            rec.uplink_bytes = u.uplinkBytes;
            rec.downlink_bytes = u.downlinkBytes;
            rec.uplink_packets = u.uplinkPackets;
            rec.downlink_packets = u.downlinkPackets;
            rec.byte_quota = u.byteQuota;
            rec.cleared_up = u.clearedUplinkBytes;
            rec.cleared_down = u.clearedDownlinkBytes;
            if (auto ok = restore_user(std::move(rec)); !ok) return std::unexpected("ssmapi cache: " + ok.error());
            ++loaded;
        }
        return loaded;
    }
}
