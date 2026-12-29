// Install the packaged web console once. Only nxd serves HTTP.
#include <zlib.h>
#include "embedded_dashboard_assets.inc"

import std;
import cli.commands;
import cli.route_files;

namespace {
    constexpr cli::Usage dashboard_usage{"usage: {} dashboard export <new-directory>\n"};

    auto write_asset(std::ofstream& out, dashboard_assets::Entry const& asset) -> bool {
        if (!asset.gzipped)
            return static_cast<bool>(out.write(reinterpret_cast<char const*>(asset.data), asset.size));
        z_stream stream{};
        stream.next_in = const_cast<Bytef*>(asset.data);
        stream.avail_in = static_cast<uInt>(asset.size);
        if (inflateInit2(&stream, MAX_WBITS + 16) != Z_OK) return false;
        struct Cleanup {
            z_stream& stream;
            ~Cleanup() { inflateEnd(&stream); }
        } cleanup{stream};
        std::array<Bytef, 32768> buffer;
        for (;;) {
            stream.next_out = buffer.data();
            stream.avail_out = static_cast<uInt>(buffer.size());
            auto status = inflate(&stream, Z_NO_FLUSH);
            if ((status != Z_OK && status != Z_STREAM_END) || stream.total_out > 4 * 1024 * 1024) return false;
            if (!out.write(reinterpret_cast<char const*>(buffer.data()), buffer.size() - stream.avail_out)) return false;
            if (status == Z_STREAM_END) return stream.avail_in == 0;
        }
    }
}

auto nexus_dashboard(int argc, char** argv) -> int {
    if ((argc == 2 && std::string_view(argv[1]) == "--help") ||
        (argc == 3 && std::string_view(argv[1]) == "export" && std::string_view(argv[2]) == "--help")) {
        std::cout << dashboard_usage;
        return 0;
    }
    if (argc != 3 || std::string_view(argv[1]) != "export" || !argv[2][0] || argv[2][0] == '-') {
        std::cerr << dashboard_usage;
        return 2;
    }
    namespace fs = std::filesystem;
    fs::path root(argv[2]);
    if (root.is_relative()) if (auto wd = route_config::working_directory()) root = *wd / root;
    std::error_code ec;
    if (!fs::create_directory(root, ec)) {
        std::cerr << "cannot create " << root << ": " << (ec ? ec.message() : "already exists") << '\n';
        return 1;
    }
    // The generator validates every relative path and places index.html last.
    for (auto const& asset : dashboard_assets::kEntries) {
        auto file = root / asset.route;
        fs::create_directories(file.parent_path(), ec);
        if (!ec) {
            std::ofstream out(file, std::ios::binary | std::ios::noreplace);
            if (out && write_asset(out, asset)) {
                out.close();
                if (out) continue;
            }
        }
        std::cerr << "failed to export " << file << '\n';
        fs::remove_all(root, ec);
        if (ec) std::cerr << "could not clean up " << root << ": " << ec.message() << '\n';
        return 1;
    }
    std::cout << "Dashboard exported to " << root << '\n';
    return 0;
}
