module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#endif

module platform.process_owner;
import std;

namespace platform {
    namespace {
        auto pid_executable(std::uint32_t pid) -> std::string {
            if (pid == 0) return ":System Idle Process";
            if (pid == 4) return ":System";
            HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!h) return {};
            std::wstring wbuf(1024, L'\0');
            DWORD wlen = static_cast<DWORD>(wbuf.size());
            bool ok = false;
            for (int tries = 0; tries < 4; ++tries) {
                wlen = static_cast<DWORD>(wbuf.size());
                if (::QueryFullProcessImageNameW(h, 0, wbuf.data(), &wlen) != 0) { ok = true; break; }
                if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || wbuf.size() >= 32768) break;
                wbuf.resize(wbuf.size() * 2, L'\0');
            }
            ::CloseHandle(h);
            if (!ok || wlen == 0) return {};
            int u8len = ::WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), static_cast<int>(wlen), nullptr, 0, nullptr, nullptr);
            if (u8len <= 0) return {};
            std::string out(static_cast<std::size_t>(u8len), '\0');
            ::WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), static_cast<int>(wlen), out.data(), u8len, nullptr, nullptr);
            return out;
        }
        auto fetch_tcp_table(ULONG af, std::vector<std::byte>& buf) -> bool {
            DWORD size = 0;
            DWORD rc = ::GetExtendedTcpTable(nullptr, &size, FALSE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
            for (int tries = 0; tries < 6 && rc == ERROR_INSUFFICIENT_BUFFER && size > 0; ++tries) {
                buf.resize(size);
                rc = ::GetExtendedTcpTable(buf.data(), &size, FALSE, af, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
                if (rc == NO_ERROR) { buf.resize(size); return true; }
            }
            return false;
        }
        auto fetch_udp_table(ULONG af, std::vector<std::byte>& buf) -> bool {
            DWORD size = 0;
            DWORD rc = ::GetExtendedUdpTable(nullptr, &size, FALSE, af, UDP_TABLE_OWNER_PID, 0);
            for (int tries = 0; tries < 6 && rc == ERROR_INSUFFICIENT_BUFFER && size > 0; ++tries) {
                buf.resize(size);
                rc = ::GetExtendedUdpTable(buf.data(), &size, FALSE, af, UDP_TABLE_OWNER_PID, 0);
                if (rc == NO_ERROR) { buf.resize(size); return true; }
            }
            return false;
        }
        template <class Table, class Row>
        auto table_count(std::vector<std::byte> const& buf) noexcept -> DWORD {
            if (buf.size() < offsetof(Table, table)) return 0;
            auto const* tbl = reinterpret_cast<Table const*>(buf.data());
            std::size_t avail = (buf.size() - offsetof(Table, table)) / sizeof(Row);
            return static_cast<DWORD>(std::min<std::size_t>(tbl->dwNumEntries, avail));
        }
        auto port_host(DWORD net_port) noexcept -> std::uint16_t {
            return ntohs(static_cast<std::uint16_t>(net_port & 0xffffu));
        }
        auto same_bytes(void const* a, std::span<std::uint8_t const> b) noexcept -> bool {
            return std::memcmp(a, b.data(), b.size()) == 0;
        }
        auto same_v6_or_mapped(std::uint8_t const* addr16, IpAddress const& ip) noexcept -> bool {
            if (ip.size == 16) return same_bytes(addr16, ip.view());
            if (ip.size == 4) {
                return std::all_of(addr16, addr16 + 10, [](std::uint8_t x) { return x == 0; }) &&
                    addr16[10] == 0xff && addr16[11] == 0xff && same_bytes(addr16 + 12, ip.view());
            }
            return false;
        }
        auto zero_bytes(void const* a, std::size_t len) noexcept -> bool {
            auto const* p = static_cast<std::uint8_t const*>(a);
            return std::all_of(p, p + len, [](std::uint8_t x) { return x == 0; });
        }
    }

    auto lookup_socket_owner(SocketTuple const& tuple) -> std::optional<ProcessOwner> {
        if (tuple.local_port == 0) return std::nullopt;
        ULONG af = (tuple.local_ip.size == 16) ? AF_INET6 : AF_INET;
        std::vector<std::byte> buf;
        std::optional<std::uint32_t> best_pid;
        std::optional<std::uint32_t> fallback_pid;
        if (!tuple.is_udp) {
            if (!fetch_tcp_table(af, buf)) return std::nullopt;
            if (af == AF_INET) {
                auto const* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID const*>(buf.data());
                DWORD const count = table_count<MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID>(buf);
                for (DWORD i = 0; i < count; ++i) {
                    auto const& r = tbl->table[i];
                    if (r.dwOwningPid == 0 || port_host(r.dwLocalPort) != tuple.local_port) continue;
                    bool loc_ok = tuple.local_ip.size == 4 && same_bytes(&r.dwLocalAddr, tuple.local_ip.view());
                    bool rem_ok = tuple.remote_ip.size == 0 || (tuple.remote_ip.size == 4 && same_bytes(&r.dwRemoteAddr, tuple.remote_ip.view()));
                    if (loc_ok && rem_ok && port_host(r.dwRemotePort) == tuple.remote_port) {
                        if (r.dwState == MIB_TCP_STATE_ESTAB) { best_pid = r.dwOwningPid; break; }
                        if (!fallback_pid && r.dwState != MIB_TCP_STATE_TIME_WAIT) fallback_pid = r.dwOwningPid;
                    }
                }
            } else {
                auto const* tbl = reinterpret_cast<MIB_TCP6TABLE_OWNER_PID const*>(buf.data());
                DWORD const count = table_count<MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID>(buf);
                for (DWORD i = 0; i < count; ++i) {
                    auto const& r = tbl->table[i];
                    if (r.dwOwningPid == 0 || port_host(r.dwLocalPort) != tuple.local_port) continue;
                    bool loc_ok = tuple.local_ip.size == 16 && same_bytes(r.ucLocalAddr, tuple.local_ip.view());
                    bool rem_ok = tuple.remote_ip.size == 0 || (tuple.remote_ip.size == 16 && same_bytes(r.ucRemoteAddr, tuple.remote_ip.view()));
                    if (loc_ok && rem_ok && port_host(r.dwRemotePort) == tuple.remote_port) {
                        if (r.dwState == MIB_TCP_STATE_ESTAB) { best_pid = r.dwOwningPid; break; }
                        if (!fallback_pid && r.dwState != MIB_TCP_STATE_TIME_WAIT) fallback_pid = r.dwOwningPid;
                    }
                }
            }
        } else {
            auto scan_udp6 = [&]() {
                std::vector<std::byte> buf6;
                if (!fetch_udp_table(AF_INET6, buf6)) return;
                auto const* tbl = reinterpret_cast<MIB_UDP6TABLE_OWNER_PID const*>(buf6.data());
                DWORD const count = table_count<MIB_UDP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID>(buf6);
                for (DWORD i = 0; i < count; ++i) {
                    auto const& r = tbl->table[i];
                    if (r.dwOwningPid == 0 || port_host(r.dwLocalPort) != tuple.local_port) continue;
                    if (same_v6_or_mapped(r.ucLocalAddr, tuple.local_ip)) { best_pid = r.dwOwningPid; return; }
                    if (zero_bytes(r.ucLocalAddr, 16) && !fallback_pid) fallback_pid = r.dwOwningPid;
                }
            };
            if (af == AF_INET) {
                if (fetch_udp_table(AF_INET, buf)) {
                    auto const* tbl = reinterpret_cast<MIB_UDPTABLE_OWNER_PID const*>(buf.data());
                    DWORD const count = table_count<MIB_UDPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID>(buf);
                    for (DWORD i = 0; i < count; ++i) {
                        auto const& r = tbl->table[i];
                        if (r.dwOwningPid == 0 || port_host(r.dwLocalPort) != tuple.local_port) continue;
                        if (tuple.local_ip.size == 4 && same_bytes(&r.dwLocalAddr, tuple.local_ip.view())) {
                            best_pid = r.dwOwningPid; break;
                        }
                        if (r.dwLocalAddr == 0 && !fallback_pid) fallback_pid = r.dwOwningPid;
                    }
                }
                if (!best_pid) scan_udp6();
            } else {
                scan_udp6();
            }
        }
        auto chosen = best_pid ? best_pid : fallback_pid;
        if (!chosen || *chosen == 0) return std::nullopt;
        return ProcessOwner{.pid = *chosen, .uid = 0, .executable = pid_executable(*chosen)};
    }
}
