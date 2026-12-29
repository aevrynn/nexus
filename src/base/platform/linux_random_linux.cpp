module;
#include <cerrno>
#include <cstddef>
#include <sys/random.h>
#ifdef NEXUS_TEST_LINUX_RANDOM
extern "C" bool nexus_test_linux_random(void*, std::size_t, unsigned int, std::ptrdiff_t*) noexcept;
#endif

module platform.linux_random;
import std;

namespace platform {
    auto secure_random(std::span<std::byte> bytes) noexcept -> std::expected<void, std::error_code> {
        if (bytes.empty()) return {};
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            std::ptrdiff_t count;
#ifdef NEXUS_TEST_LINUX_RANDOM
            if (!nexus_test_linux_random(bytes.data() + offset, bytes.size() - offset,
                    linux_random_abi::nonblocking_flag, &count))
#endif
                count = ::getrandom(bytes.data() + offset, bytes.size() - offset,
                    linux_random_abi::nonblocking_flag);
            if (count < 0) {
                auto error = errno;
                if (error == std::to_underlying(std::errc::interrupted)) continue;
                return std::unexpected(std::error_code(error, std::generic_category()));
            }
            if (!count) return std::unexpected(std::make_error_code(std::errc::io_error));
            offset += static_cast<std::size_t>(count);
        }
        return {};
    }
}
