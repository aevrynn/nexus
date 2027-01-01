module control_api.listener_user_cache;
import std;
import encoding.base64;
import encoding.json;
import glaze;
import platform.os_fs;
import relay;
import rulefile;
import state.core;
import state.file;
import utility;

namespace control_api {
    namespace cache_detail {
        using Counters = relay::ListenerAccount::Counters;

        struct Account {
            std::string name;
            glaze::raw_json_view credential;
            bool enabled = false;
            std::uint64_t byte_quota = 0;
            Counters total;
            Counters cleared;
        };

        struct Document {
            std::uint32_t version = 0;
            std::vector<Account> users;
        };

        struct Options : glaze::opts {
            bool validate_trailing_whitespace = true;
            bool validate_skipped = true;
        };
        constexpr auto strict = [] {
            Options opts{};
            opts.null_terminated = false;
            opts.error_on_unknown_keys = true;
            opts.error_on_missing_keys = true;
            return opts;
        }();

        struct PrivateText {
            std::string text;
            ~PrivateText() { utility::secure_zero(text.data(), text.size()); }
        };

        struct Credential {
            std::array<std::uint8_t, 32> bytes{};
            ~Credential() { utility::secure_zero(std::span(bytes)); }
        };

        auto read_private(state::NativeHandle parent, std::string_view name, platform::OsFileStat const& file,
            PrivateText& raw) -> std::expected<void, std::string> {
            if (!file.is_regular || !file.size || file.size > rulefile::max_file_bytes)
                return std::unexpected("invalid listener user cache file or size");
            auto input = state::open_dir_read(parent, name, true, state::Stage::open);
            if (!input) return std::unexpected("cannot open private listener user cache: " + input.error().os.message());
            raw.text.resize(static_cast<std::size_t>(file.size));
            auto count = state::read_handle(input->get(), std::as_writable_bytes(std::span(raw.text)), state::Stage::read);
            if (!count || *count != raw.text.size()) return std::unexpected("cannot read listener user cache");
            return {};
        }

        auto restore(state::NativeHandle parent, std::string_view name, platform::OsFileStat const& file,
            relay::ListenerUserDirectory& staged) -> std::expected<void, std::string> {
            PrivateText raw;
            if (auto ok = read_private(parent, name, file, raw); !ok) return ok;
            Document doc;
            if (glaze::read<strict>(doc, std::string_view(raw.text)) || doc.version != 2)
                return std::unexpected("invalid or unsupported listener user cache, expected version 2");
            for (auto& user : doc.users) {
                // Keep encoded secrets in the original wiped read buffer.
                auto encoded = user.credential.str;
                if (encoded.size() < 6 || encoded.front() != '"' || encoded.back() != '"')
                    return std::unexpected("invalid listener user cache credential");
                Credential key;
                auto length = encoding::decode_base64_strict(encoded.substr(1, encoded.size() - 2), key.bytes);
                if (!length || !*length) return std::unexpected("invalid listener user cache credential");
                using Directory = relay::ListenerUserDirectory;
                auto result = staged.upsert(user.name, std::span(key.bytes).first(*length), user.enabled,
                    user.byte_quota, Directory::Write::create, user.total, user.cleared);
                if (result != Directory::Result::ok)
                    return std::unexpected("invalid or duplicate listener user cache entry");
            }
            return {};
        }

        auto append_counters(std::string& out, Counters const& c) -> void {
            std::format_to(std::back_inserter(out),
                R"({{"up_bytes":{},"down_bytes":{},"up_packets":{},"down_packets":{}}})",
                c.up_bytes, c.down_bytes, c.up_packets, c.down_packets);
        }

        // A directory sync failure can be reported after a successful rename.
        // Only adopt the new identity for a retry if we find our exact bytes.
        auto matches(std::string const& path, platform::OsFileStat const& file, std::string_view data) -> bool {
            if (!file.is_regular || file.size != data.size()) return false;
            std::filesystem::path target(path);
            auto parent = state::open_directory(target.parent_path());
            PrivateText check;
            return parent && read_private(parent->get(), target.filename().string(), file, check) &&
                   check.text == data && file == platform::stat_file(path, false);
        }
    }

    // Between directory revisions each lifetime counter and each reporting
    // baseline can only increase. Their wide sum detects changes without any
    // additional worker writes or a per-user shadow copy.
    auto ListenerUserCache::Progress::add(relay::ListenerAccount::Counters const& c) noexcept -> void {
        for (auto value : {c.up_bytes, c.down_bytes, c.up_packets, c.down_packets}) {
            low += value;
            high += low < value;
        }
    }

    auto ListenerUserCache::open(std::shared_ptr<relay::ListenerUserDirectory> users,
        std::string path, std::uint32_t interval_ms) -> std::expected<void, std::string> {
        if (users_) return std::unexpected("listener user cache is already open");
        if (path.empty()) return {};
        if (!users || !platform::is_absolute_path(path) || platform::has_dot_component(path, true))
            return std::unexpected("listener user cache requires a directory and an absolute file path");
        try {
            auto target = std::filesystem::path(path);
            auto name = target.filename().string();
            if (name.empty()) return std::unexpected("missing listener user cache filename");
            // Canonicalize only the parent (e.g. /var on Darwin). The file
            // itself is inspected and opened without following symlinks.
            std::error_code ec;
            auto parent = std::filesystem::weakly_canonical(target.parent_path(), ec);
            if (ec) return std::unexpected("cannot resolve listener user cache directory: " + ec.message());
            path = (parent / target.filename()).string();
            auto dir = state::open_directory(parent);
            if (!dir && dir.error().os == std::errc::no_such_file_or_directory) {
                if (auto ok = platform::ensure_private_directory(parent); !ok)
                    return std::unexpected("cannot create listener user cache directory: " + ok.error());
                dir = state::open_directory(parent);
            }
            if (!dir) return std::unexpected("cannot open listener user cache directory: " + dir.error().os.message());
            auto exists = state::dir_entry_exists(dir->get(), name, state::Stage::open);
            if (!exists) return std::unexpected("cannot inspect listener user cache: " + exists.error().os.message());
            auto file = platform::stat_file(path, false);
            if (*exists != file.exists) return std::unexpected("listener user cache changed during startup");
            Progress progress;
            if (*exists) {
                relay::ListenerUserDirectory staged;
                if (auto ok = cache_detail::restore(dir->get(), name, file, staged); !ok) return ok;
                if (file != platform::stat_file(path, false))
                    return std::unexpected("listener user cache changed during restore");
                auto records = staged.snapshot();
                for (auto const& account : *records) {
                    progress.add(account->usage->totals());
                    progress.add(account->usage->cleared);
                }
                if (!users->initialize(std::move(staged)))
                    return std::unexpected("cannot restore listener user cache into a populated directory");
            }
            saved_progress_ = progress;
            saved_revision_ = (*exists || users->snapshot()->empty()) ? users->revision() : 0;
            file_ = file;
            interval_ = std::chrono::milliseconds(std::max<std::uint32_t>(1000, interval_ms));
            next_save_ = Clock::now() + interval_;
            users_ = std::move(users);
            path_ = std::move(path);
            return {};
        } catch (std::exception const&) {
            return std::unexpected("cannot initialize listener user cache");
        }
    }

    auto ListenerUserCache::warn(std::string_view reason) noexcept -> void {
        if (std::exchange(warned_, true)) return;
        try { std::cerr << "listener user cache: " << reason << '\n'; } catch (...) {}
    }

    auto ListenerUserCache::flush() noexcept -> void {
        if (path_.empty()) return;
        try {
            auto const revision = users_->revision();
            auto accounts = users_->snapshot();
            if (revision == saved_revision_) {
                Progress progress;
                for (auto const& account : *accounts) {
                    progress.add(account->usage->totals());
                    progress.add(account->usage->cleared);
                }
                if (progress == saved_progress_) return;
            }
            // ASCII names need at most two output bytes per input byte. Reserve
            // before appending any secrets so reallocations cannot leak copies.
            constexpr auto max_bytes = rulefile::max_file_bytes;
            std::size_t capacity = 32;
            for (auto const& account : *accounts) {
                capacity += 512 + 2 * account->username.size();
                if (capacity > max_bytes) {
                    // Leave room to finish the last record before checking size.
                    capacity = max_bytes + 1024;
                    break;
                }
            }
            cache_detail::PrivateText buffer;
            auto& out = buffer.text;
            out.reserve(capacity);
            out += R"({"version":2,"users":[)";
            Progress progress;
            for (auto const& account : *accounts) {
                auto total = account->usage->totals();
                auto const& cleared = account->usage->cleared;
                progress.add(total);
                progress.add(cleared);
                if (out.back() != '[') out.push_back(',');
                out += R"({"name":)";
                encoding::append_json_quote(out, account->username);
                cache_detail::PrivateText encoded{encoding::encode_base64(account->key_span())};
                out += R"(,"credential":")";
                out += encoded.text;
                std::format_to(std::back_inserter(out), R"(","enabled":{},"byte_quota":{},"total":)",
                    account->enabled.load(std::memory_order_relaxed), account->byte_quota.load(std::memory_order_relaxed));
                cache_detail::append_counters(out, total);
                out += R"(,"cleared":)";
                cache_detail::append_counters(out, cleared);
                out.push_back('}');
                if (out.size() > max_bytes - 3) return warn("size limit exceeded");
            }
            out += "]}\n";
            if (users_->revision() != revision) return;
            if (file_ != platform::stat_file(path_, false)) return warn("file changed outside the host");
            auto saved = rulefile::replace_file(path_, out, &file_);
            auto published = platform::stat_file(path_, false);
            if (!saved) {
                if (published != file_ && cache_detail::matches(path_, published, out)) file_ = published;
                return warn("cannot complete atomic save");
            }
            if (!published.is_regular || published.size != out.size()) return warn("cannot verify replacement");
            file_ = published;
            saved_revision_ = revision;
            saved_progress_ = progress;
            warned_ = false;
        } catch (...) {
            // Keep the old checkpoint and retry on the next poll or shutdown.
            warn("cannot save user data");
        }
    }
}
