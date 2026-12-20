#pragma once

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(std::string_view tag) {
        auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() / std::format("nexus_w36_{}_{}", tag, stamp);
        std::filesystem::create_directories(path);
    }
    ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};

auto write_text(std::filesystem::path const& p, std::string_view text) -> void {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    expect(bool(out), "open temp file");
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    out.flush();
    expect(out.good(), "flush temp file");
}
