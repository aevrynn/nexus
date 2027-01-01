#pragma once

// A private fixture file works for both the host's raw key loader and
// structured plugin options. Use the same permission requirements as the CLI.
namespace stream_test {
    struct Credential {
        std::filesystem::path path;
        explicit Credential(std::string_view contents) {
            path = std::filesystem::temp_directory_path() /
                std::format("nexus-stream-{}-{}", std::chrono::steady_clock::now().time_since_epoch().count(),
                            std::random_device{}()) / "credential";
            auto written = platform::write_private_file_atomic(path, contents, true);
            if (!written) {
                std::error_code ec;
                std::filesystem::remove(path.parent_path(), ec);
                throw std::runtime_error(written.error());
            }
        }
        Credential(Credential const&) = delete;
        auto operator=(Credential const&) -> Credential& = delete;
        ~Credential() {
            std::error_code ec;
            std::filesystem::remove(path, ec);
            std::filesystem::remove(path.parent_path(), ec);
        }
    };
}
