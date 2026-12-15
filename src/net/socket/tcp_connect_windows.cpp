module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#endif

module net.tcp_connect;
import std;

namespace net::detail {
    auto interface_name_to_index(std::string_view name) noexcept -> std::uint32_t {
        if (name.empty() || name.size() >= 256 || name.find('\0') != std::string_view::npos) return 0;
        int const wlen = ::MultiByteToWideChar(CP_UTF8, 0, name.data(), static_cast<int>(name.size()), nullptr, 0);
        if (wlen > 0 && wlen < 256) {
            std::array<wchar_t, 256> wbuf{};
            if (::MultiByteToWideChar(CP_UTF8, 0, name.data(), static_cast<int>(name.size()), wbuf.data(), wlen) == wlen) {
                NET_LUID luid{};
                if (::ConvertInterfaceAliasToLuid(wbuf.data(), &luid) == NO_ERROR) {
                    NET_IFINDEX idx = 0;
                    if (::ConvertInterfaceLuidToIndex(&luid, &idx) == NO_ERROR && idx != 0)
                        return static_cast<std::uint32_t>(idx);
                }
            }
        }
        std::array<char, 256> buf{};
        std::ranges::copy(name, buf.begin());
        return static_cast<std::uint32_t>(::if_nametoindex(buf.data()));
    }
}
