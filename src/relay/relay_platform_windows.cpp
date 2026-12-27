module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#endif

module relay;
import std;
import corosio;
import platform.socket_options;
import :tcp_listener_helpers;
import :platform;

namespace relay {
    namespace tcp_listener_detail {
        // Explicitly detach a Windows socket's underlying FILE_OBJECT from its IOCP
        // (FileReplaceCompletionInformation = 61) so callers can verify success before
        // releasing ownership, since Corosio's socket release() is best-effort.
        auto dissociate_native_socket(NativeSocketHandle h) noexcept -> bool {
            if (!is_valid_native_socket(h)) return false;
            using NtSetInformationFileFn = LONG(NTAPI*)(HANDLE, ULONG_PTR*, void*, ULONG, ULONG);
            static NtSetInformationFileFn const fn = []() noexcept -> NtSetInformationFileFn {
                if (HMODULE mod = ::GetModuleHandleW(L"ntdll.dll")) {
                    return reinterpret_cast<NtSetInformationFileFn>(
                        reinterpret_cast<void (*)()>(::GetProcAddress(mod, "NtSetInformationFile")));
                }
                return nullptr;
            }();
            if (!fn) return false;
            ULONG_PTR iosb[2] = {0, 0};
            void* info[2] = {nullptr, nullptr};
            constexpr ULONG kFileReplaceCompletionInformation = 61;
            return fn(reinterpret_cast<HANDLE>(static_cast<SOCKET>(h)), iosb, &info, sizeof(info),
                      kFileReplaceCompletionInformation) == 0;
        }

        auto duplicate_native_socket(NativeSocketHandle src) noexcept
            -> std::expected<NativeSocketHandle, std::error_code> {
            if (!is_valid_native_socket(src))
                return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
            WSAPROTOCOL_INFOW info{};
            if (::WSADuplicateSocketW(static_cast<SOCKET>(src), ::GetCurrentProcessId(), &info) != 0)
                return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
            DWORD flags = WSA_FLAG_OVERLAPPED;
#ifdef WSA_FLAG_NO_HANDLE_INHERIT
            flags |= WSA_FLAG_NO_HANDLE_INHERIT;
#endif
            SOCKET dup = ::WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, flags);
            if (dup == INVALID_SOCKET)
                return std::unexpected(std::error_code(static_cast<int>(::WSAGetLastError()), std::system_category()));
            return static_cast<NativeSocketHandle>(dup);
        }

        auto listen_native_socket(NativeSocketHandle fd) noexcept -> std::error_code {
            if (!is_valid_native_socket(fd)) return std::make_error_code(std::errc::bad_file_descriptor);
            if (::listen(static_cast<SOCKET>(fd), SOMAXCONN) == SOCKET_ERROR)
                return {static_cast<int>(::WSAGetLastError()), std::system_category()};
            return {};
        }

        auto tune_accepted_tcp_low_latency(NativeSocketHandle h) noexcept -> void {
            if (is_valid_native_socket(h)) platform::tune_tcp_low_latency(platform::to_socket_handle(h));
        }
    }

    namespace udp_batch_platform {
        auto drain_udp_recv_batch(std::uintptr_t, int, KeepGoingFn, OnPacketFn, void*) -> void {}

        auto try_send_udp_batch_multi(std::uintptr_t, std::span<UdpBatchOutItem const>) noexcept
            -> std::expected<std::size_t, std::error_code> {
            return std::size_t{0};
        }

        auto try_send_udp_batch_single(std::uintptr_t, io::endpoint const&, std::span<UdpBatchSlice const>) noexcept
            -> std::expected<std::size_t, std::error_code> {
            return std::size_t{0};
        }
    }
}
