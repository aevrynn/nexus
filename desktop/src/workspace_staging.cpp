module desktop.workspace_staging;

import std;
import desktop.paths;
import desktop.workspace_models;

namespace desktop_ui_helpers {
    static auto wipe_and_remove_private_file(std::filesystem::path const& path) noexcept -> void {
        if (path.empty()) return;
        try {
            std::error_code ec;
            auto st = std::filesystem::symlink_status(path, ec);
            if (!ec && std::filesystem::is_regular_file(st) && !std::filesystem::is_symlink(st)) {
                auto sz = std::filesystem::file_size(path, ec);
                if (!ec && sz > 0 && sz <= 16ULL * 1024ULL * 1024ULL) {
                    if (std::ofstream out(path, std::ios::binary | std::ios::in | std::ios::out); out) {
                        std::string zeros(static_cast<std::size_t>(std::min<std::uintmax_t>(sz, 4096)), '\0');
                        for (std::uintmax_t rem = sz; rem > 0;) {
                            auto chunk = static_cast<std::streamsize>(std::min<std::uintmax_t>(rem, zeros.size()));
                            out.write(zeros.data(), chunk);
                            rem -= static_cast<std::uintmax_t>(chunk);
                        }
                        out.flush();
                    }
                }
            }
            std::filesystem::remove(path, ec);
        } catch (...) {
        }
    }

    auto ScopedTempFile::create_private_exclusive(std::filesystem::path candidate, std::string_view content) -> bool {
        wipe_and_remove();
        if (candidate.empty()) return false;
        if (!desktop::write_private_file_exclusive(candidate, content)) return false;
        path = std::move(candidate);
        ok = true;
        return true;
    }

    auto ScopedTempFile::wipe_and_remove() noexcept -> void {
        if (!ok || path.empty()) {
            path.clear();
            ok = false;
            return;
        }
        wipe_and_remove_private_file(path);
        path.clear();
        ok = false;
    }

    auto ScopedPrivateDir::cleanup() noexcept -> void {
        if (committed || path.empty()) return;
        desktop::wipe_and_remove_private_dir(path);
        path.clear();
    }

    static auto append_utf8_scalar(std::string& out, char32_t cp) -> void {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0x10FFFFu) {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    auto extract_kdl_quoted_strings(std::string_view kdl, bool* parse_ok) -> std::vector<std::string> {
        if (parse_ok) *parse_ok = true;
        std::vector<std::string> out;
        std::size_t i = 0;
        while (i < kdl.size()) {
            if (kdl[i] == '/' && i + 1 < kdl.size() && kdl[i + 1] == '/') {
                auto nl = kdl.find('\n', i + 2);
                i = (nl == std::string_view::npos) ? kdl.size() : (nl + 1);
                continue;
            }
            if (kdl[i] == '#' && i + 1 < kdl.size()) {
                std::size_t hashes = 0;
                while (i + hashes < kdl.size() && kdl[i + hashes] == '#') ++hashes;
                if (i + hashes < kdl.size() && kdl[i + hashes] == '"') {
                    std::size_t start = i + hashes + 1;
                    std::string end_delim(1, '"');
                    end_delim.append(hashes, '#');
                    auto end_pos = kdl.find(end_delim, start);
                    if (end_pos == std::string_view::npos) {
                        if (parse_ok) *parse_ok = false;
                        break;
                    }
                    out.emplace_back(kdl.substr(start, end_pos - start));
                    i = end_pos + end_delim.size();
                    continue;
                }
            }
            if (kdl[i] != '"') {
                ++i;
                continue;
            }
            ++i;
            std::string val;
            bool closed = false;
            while (i < kdl.size()) {
                char c = kdl[i++];
                if (c == '"') {
                    closed = true;
                    break;
                }
                if (c != '\\') {
                    val.push_back(c);
                    continue;
                }
                if (i >= kdl.size()) break;
                char esc = kdl[i++];
                switch (esc) {
                case '\\': val.push_back('\\'); break;
                case '"': val.push_back('"'); break;
                case '/': val.push_back('/'); break;
                case 'n': val.push_back('\n'); break;
                case 'r': val.push_back('\r'); break;
                case 't': val.push_back('\t'); break;
                case 'b': val.push_back('\b'); break;
                case 'f': val.push_back('\f'); break;
                case 'u':
                    if (i < kdl.size() && kdl[i] == '{') {
                        auto close = kdl.find('}', i + 1);
                        if (close != std::string_view::npos && close > i + 1 && close - (i + 1) <= 6) {
                            std::uint32_t cp = 0;
                            auto hex = kdl.substr(i + 1, close - (i + 1));
                            auto [p, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), cp, 16);
                            if (ec == std::errc{} && p == hex.data() + hex.size() && cp <= 0x10FFFFu) {
                                append_utf8_scalar(val, static_cast<char32_t>(cp));
                            }
                            i = close + 1;
                        }
                    }
                    break;
                default:
                    val.push_back(esc);
                    break;
                }
            }
            if (closed) out.push_back(std::move(val));
            else if (parse_ok) *parse_ok = false;
        }
        return out;
    }

    static auto path_from_utf8_sv(std::string_view sv) -> std::filesystem::path {
        return std::filesystem::path(std::u8string_view(
            reinterpret_cast<char8_t const*>(sv.data()), sv.size()));
    }

    auto scan_staging_dir_nonthrowing(std::filesystem::path const& root_dir) noexcept
        -> StagingDirScanResult {
        StagingDirScanResult out{};
        if (root_dir.empty()) {
            out.status = StagingScanStatus::missing;
            return out;
        }
        try {
            std::error_code ec;
            auto const root_st = std::filesystem::symlink_status(root_dir, ec);
            if (ec == std::errc::no_such_file_or_directory || (!ec && !std::filesystem::exists(root_st))) {
                out.status = StagingScanStatus::missing;
                return out;
            }
            if (ec || !std::filesystem::is_directory(root_st) || std::filesystem::is_symlink(root_st)) {
                out.status = StagingScanStatus::error;
                return out;
            }

            std::vector<std::filesystem::path> pending_dirs;
            pending_dirs.push_back(root_dir);
            std::filesystem::directory_iterator const end{};

            while (!pending_dirs.empty()) {
                auto cur_dir = std::move(pending_dirs.back());
                pending_dirs.pop_back();

                ec.clear();
                for (auto it = std::filesystem::directory_iterator(cur_dir, ec); !ec && it != end; it.increment(ec)) {
                    auto const entry_path = it->path();
                    std::error_code sec;
                    auto const est = std::filesystem::symlink_status(entry_path, sec);
                    if (sec || std::filesystem::is_symlink(est)) {
                        out.status = StagingScanStatus::error;
                        out.files.clear();
                        out.subdirs.clear();
                        return out;
                    }
                    if (std::filesystem::is_regular_file(est)) {
                        out.files.push_back(entry_path);
                    } else if (std::filesystem::is_directory(est)) {
                        out.subdirs.push_back(entry_path);
                        pending_dirs.push_back(entry_path);
                    } else {
                        out.status = StagingScanStatus::error;
                        out.files.clear();
                        out.subdirs.clear();
                        return out;
                    }
                }
                if (ec) {
                    out.status = StagingScanStatus::error;
                    out.files.clear();
                    out.subdirs.clear();
                    return out;
                }
            }

            out.status = StagingScanStatus::complete;
            return out;
        } catch (...) {
            out.status = StagingScanStatus::error;
            out.files.clear();
            out.subdirs.clear();
            return out;
        }
    }

    auto compare_staged_file_path(
        std::filesystem::path const& staged_file,
        std::filesystem::path const& candidate) noexcept -> PathCompareResult {
        try {
            std::error_code ec;
            bool const eq = std::filesystem::equivalent(staged_file, candidate, ec);
            if (!ec) return eq ? PathCompareResult::same : PathCompareResult::different;

            std::error_code ec_a;
            auto const a = std::filesystem::weakly_canonical(staged_file, ec_a);
            if (ec_a) return PathCompareResult::indeterminate;

            std::error_code ec_b;
            auto const b = std::filesystem::weakly_canonical(candidate, ec_b);
            if (ec_b) return PathCompareResult::indeterminate;

            return (a == b) ? PathCompareResult::same : PathCompareResult::different;
        } catch (...) {
            return PathCompareResult::indeterminate;
        }
    }

    auto prune_committed_ovpn_staging_dir(
        std::filesystem::path const& staged_dir,
        std::span<desktop::OutboundItem const> committed_items) noexcept -> bool {
        if (staged_dir.empty()) return false;
        try {
            std::vector<std::filesystem::path> kdl_paths;
            for (auto const& ob : committed_items) {
                if (ob.kind != "custom_kdl" || ob.custom_kdl.empty()) continue;
                bool parse_ok = true;
                auto literals = extract_kdl_quoted_strings(ob.custom_kdl, &parse_ok);
                if (!parse_ok) return true;
                for (auto const& literal : literals) {
                    if (literal.empty() || literal.find('\0') != std::string::npos) continue;
                    if (!literal.contains('/') && !literal.contains('\\')) continue;
                    kdl_paths.push_back(path_from_utf8_sv(literal));
                }
            }
            if (kdl_paths.empty()) {
                std::error_code ec;
                auto const st = std::filesystem::symlink_status(staged_dir, ec);
                if (!ec && std::filesystem::is_directory(st) && !std::filesystem::is_symlink(st)) {
                    desktop::wipe_and_remove_private_dir(staged_dir);
                }
                return false;
            }

            auto const scan = scan_staging_dir_nonthrowing(staged_dir);
            if (scan.status == StagingScanStatus::missing) return false;
            if (scan.status != StagingScanStatus::complete) return true;

            std::vector<std::filesystem::path> unreferenced;
            std::size_t referenced_count = 0;
            for (auto const& f : scan.files) {
                bool used = false;
                for (auto const& cand : kdl_paths) {
                    auto const cmp = compare_staged_file_path(f, cand);
                    if (cmp == PathCompareResult::indeterminate) return true;
                    if (cmp == PathCompareResult::same) {
                        used = true;
                        break;
                    }
                }
                if (used) ++referenced_count;
                else unreferenced.push_back(f);
            }

            if (referenced_count == 0) {
                desktop::wipe_and_remove_private_dir(staged_dir);
                return false;
            }

            for (auto const& u : unreferenced) wipe_and_remove_private_file(u);
            auto subdirs = scan.subdirs;
            std::ranges::sort(subdirs, [](auto const& a, auto const& b) { return a.native().size() > b.native().size(); });
            for (auto const& d : subdirs) {
                std::error_code rec;
                if (std::filesystem::is_empty(d, rec) && !rec) std::filesystem::remove(d, rec);
            }
            return true;
        } catch (...) {
            return true;
        }
    }

    auto finalize_ovpn_staging_dir(
        ScopedPrivateDir& staged,
        std::span<desktop::OutboundItem const> committed_items) noexcept -> bool {
        auto const dir = staged.release();
        if (dir.empty()) return false;
        return prune_committed_ovpn_staging_dir(dir, committed_items);
    }
}
