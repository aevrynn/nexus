module;
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

module cli.tun_strict_network;
import std;
import functional;
import packet.tun_default_policy;
import platform.os_fs;
import platform.unique_fd;
import state.core;

namespace cli::tun_enabled {
    namespace {
        constexpr std::size_t max_record = 16 * 1024 * 1024;
        constexpr std::string_view version = "NXTUN01";
        constexpr std::size_t id_length = 32;
        using Recovery = packet::TunPolicyRecovery;

        // systemd supplies a private directory and a fresh id per invocation.
        // Holding a nonblocking directory lock excludes cleanup during startup,
        // reload and normal shutdown without leaving a resident monitor.
        auto acquire(platform::UniqueFd& lock, std::filesystem::path& file) -> bool {
            char const* root = std::getenv("RUNTIME_DIRECTORY");
            char const* id = std::getenv("INVOCATION_ID");
            if (!root || !*root || !id || !*id) return true;
            auto key = std::string_view(id);
            if (key.size() != id_length || key.find_first_not_of("0123456789abcdef") != key.npos ||
                *root != '/' || std::string_view(root).contains(':')) return false;
            lock.reset(::open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            struct stat info{};
            if (!lock || ::fstat(lock.get(), &info) || info.st_uid != ::geteuid() ||
                (info.st_mode & 0077) || ::flock(lock.get(), LOCK_EX | LOCK_NB)) return false;
            file = std::filesystem::path(root) / std::format("tun-{}.lease", key);
            return true;
        }

        auto identity(std::filesystem::path const& file) -> std::string {
            struct stat net{};
            if (::stat("/proc/self/ns/net", &net)) return {};
            return std::format("{} {} {}\n", version, file.filename().native(), net.st_ino);
        }

        auto checksum(std::string_view value) -> state::Fingerprint {
            return state::fingerprint(std::as_bytes(std::span(value)));
        }

        auto recover() -> bool {
            platform::UniqueFd lock;
            std::filesystem::path file;
            if (!acquire(lock, file)) return false;
            if (file.empty()) return true;
            auto record = platform::read_confined_regular_file(file.parent_path(), file.filename().native(), max_record, false);
            using Status = platform::ConfinedFileRead::Status;
            if (record.status == Status::not_found) return true;
            auto prefix = identity(file);
            std::string_view bytes(record.body);
            if (record.status != Status::ok || prefix.empty() || !bytes.starts_with(prefix) ||
                bytes.size() < prefix.size() + sizeof(state::Fingerprint)) return false;
            bytes.remove_suffix(sizeof(state::Fingerprint));
            auto digest = checksum(bytes);
            if (std::memcmp(bytes.data() + bytes.size(), digest.data(), digest.size())) return false;
            bytes.remove_prefix(prefix.size());
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
            if (!Recovery::restore({reinterpret_cast<std::uint8_t const*>(bytes.data()), bytes.size()}, deadline))
                return false;
            return ::unlink(file.c_str()) == 0;
        }
    }

    auto StrictTunNetwork::prepare_recovery() -> bool {
        std::filesystem::path file;
        if (!acquire(recovery_dir_, file)) return false;
        if (file.empty()) return true;
        struct stat info{};
        if (::lstat(file.c_str(), &info) == 0 || errno != ENOENT) return false;
        recovery_path_ = std::move(file);
        Recovery::attach(policy_, [this] { return save_recovery(); });
        return true;
    }

    auto StrictTunNetwork::save_recovery() const -> bool {
        auto bytes = identity(recovery_path_);
        if (bytes.empty() || !Recovery::encode(policy_, bytes)) return false;
        auto digest = checksum(bytes);
        bytes.append(reinterpret_cast<char const*>(digest.data()), digest.size());
        return bytes.size() <= max_record && platform::write_private_file_atomic(recovery_path_, bytes).has_value();
    }

    auto StrictTunNetwork::clear_recovery() noexcept -> bool {
        return recovery_path_.empty() || ::unlink(recovery_path_.c_str()) == 0 || errno == ENOENT;
    }

    auto cleanup_tun() -> int {
        try {
            if (recover()) return 0;
        } catch (...) {}
        std::cerr << "TUN strict-route cleanup could not be verified\n";
        return 1;
    }
}
