module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

module packet.tun_windows;
import std;

namespace packet {
    namespace {
        using AdapterHandle = void*;
        using SessionHandle = void*;
        using RawFn = void (*)();
        using CreateAdapterFn = AdapterHandle (WINAPI*)(LPCWSTR, LPCWSTR, GUID const*);
        using CloseAdapterFn = void (WINAPI*)(AdapterHandle);
        using StartSessionFn = SessionHandle (WINAPI*)(AdapterHandle, DWORD);
        using EndSessionFn = void (WINAPI*)(SessionHandle);
        using ReceivePacketFn = BYTE* (WINAPI*)(SessionHandle, DWORD*);
        using ReleaseReceivePacketFn = void (WINAPI*)(SessionHandle, BYTE const*);
        using AllocateSendPacketFn = BYTE* (WINAPI*)(SessionHandle, DWORD);
        using SendPacketFn = void (WINAPI*)(SessionHandle, BYTE const*);
        using GetAdapterLuidFn = void (WINAPI*)(AdapterHandle, ULONG64*);
        using GetReadWaitEventFn = HANDLE (WINAPI*)(SessionHandle);

        template <class Fn>
        auto as_fn(RawFn fn) noexcept -> Fn {
            return reinterpret_cast<Fn>(fn);
        }

        template <class Fn>
        auto to_raw_fn(Fn fn) noexcept -> RawFn {
            return reinterpret_cast<RawFn>(fn);
        }

        auto to_wide(std::string_view text) -> std::wstring {
            if (text.empty()) return {};
            int len = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            if (len <= 0) return {};
            std::wstring out(static_cast<std::size_t>(len), L'\0');
            ::MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), len);
            return out;
        }

        auto derive_adapter_guid(std::string_view name) noexcept -> GUID {
            auto mix = [](std::uint64_t x) noexcept {
                x += 0x9e3779b97f4a7c15ull;
                x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
                x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
                return x ^ (x >> 31);
            };
            std::uint64_t h1 = 0xcbf29ce484222325ull;
            std::uint64_t h2 = 0x84222325cbf29ce4ull;
            for (unsigned char c : std::string_view("nexus-wintun:")) {
                h1 = (h1 ^ c) * 0x100000001b3ull;
                h2 = mix(h2 ^ c);
            }
            for (unsigned char c : name) {
                h1 = (h1 ^ c) * 0x100000001b3ull;
                h2 = mix(h2 ^ c);
            }
            h1 = mix(h1);
            h2 = mix(h2 ^ h1);
            std::array<std::uint8_t, 16> raw{};
            for (std::size_t i = 0; i < 8; ++i) {
                raw[i] = static_cast<std::uint8_t>((h1 >> (i * 8)) & 0xffu);
                raw[8 + i] = static_cast<std::uint8_t>((h2 >> (i * 8)) & 0xffu);
            }
            raw[6] = static_cast<std::uint8_t>((raw[6] & 0x0fu) | 0x50u);
            raw[8] = static_cast<std::uint8_t>((raw[8] & 0x3fu) | 0x80u);
            GUID g{};
            std::memcpy(&g, raw.data(), sizeof(g));
            return g;
        }
    }

    WindowsTun::~WindowsTun() { close(); }

    WindowsTun::WindowsTun(WindowsTun&& other) noexcept
        : dll_(std::exchange(other.dll_, nullptr)),
          adapter_(std::exchange(other.adapter_, nullptr)),
          session_(std::exchange(other.session_, nullptr)),
          close_adapter_(std::exchange(other.close_adapter_, nullptr)),
          end_session_(std::exchange(other.end_session_, nullptr)),
          receive_packet_(std::exchange(other.receive_packet_, nullptr)),
          release_packet_(std::exchange(other.release_packet_, nullptr)),
          alloc_send_(std::exchange(other.alloc_send_, nullptr)),
          send_packet_(std::exchange(other.send_packet_, nullptr)),
          read_event_(std::exchange(other.read_event_, nullptr)),
          luid_(std::exchange(other.luid_, 0)),
          name_(std::exchange(other.name_, {})) {}

    auto WindowsTun::operator=(WindowsTun&& other) noexcept -> WindowsTun& {
        if (this != &other) {
            close();
            dll_ = std::exchange(other.dll_, nullptr);
            adapter_ = std::exchange(other.adapter_, nullptr);
            session_ = std::exchange(other.session_, nullptr);
            close_adapter_ = std::exchange(other.close_adapter_, nullptr);
            end_session_ = std::exchange(other.end_session_, nullptr);
            receive_packet_ = std::exchange(other.receive_packet_, nullptr);
            release_packet_ = std::exchange(other.release_packet_, nullptr);
            alloc_send_ = std::exchange(other.alloc_send_, nullptr);
            send_packet_ = std::exchange(other.send_packet_, nullptr);
            read_event_ = std::exchange(other.read_event_, nullptr);
            luid_ = std::exchange(other.luid_, 0);
            name_ = std::exchange(other.name_, {});
        }
        return *this;
    }

    auto WindowsTun::open(WintunConfig const& cfg) -> std::expected<WindowsTun, WintunFailure> {
        if (cfg.name.empty() || cfg.name.size() > 127 || cfg.ring_capacity < 0x20000 || cfg.ring_capacity > 0x4000000)
            return std::unexpected(WintunFailure{WintunError::invalid_name});
        HMODULE dll = ::LoadLibraryExW(L"wintun.dll", nullptr, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dll) return std::unexpected(WintunFailure{WintunError::dll_missing});

        WindowsTun tun;
        tun.dll_ = static_cast<void*>(dll);
        tun.name_ = cfg.name;
        auto create_adapter = reinterpret_cast<CreateAdapterFn>(::GetProcAddress(dll, "WintunCreateAdapter"));
        auto close_adapter = reinterpret_cast<CloseAdapterFn>(::GetProcAddress(dll, "WintunCloseAdapter"));
        auto start_session = reinterpret_cast<StartSessionFn>(::GetProcAddress(dll, "WintunStartSession"));
        auto end_session = reinterpret_cast<EndSessionFn>(::GetProcAddress(dll, "WintunEndSession"));
        auto receive_packet = reinterpret_cast<ReceivePacketFn>(::GetProcAddress(dll, "WintunReceivePacket"));
        auto release_packet = reinterpret_cast<ReleaseReceivePacketFn>(::GetProcAddress(dll, "WintunReleaseReceivePacket"));
        auto alloc_send = reinterpret_cast<AllocateSendPacketFn>(::GetProcAddress(dll, "WintunAllocateSendPacket"));
        auto send_packet = reinterpret_cast<SendPacketFn>(::GetProcAddress(dll, "WintunSendPacket"));
        if (!create_adapter || !close_adapter || !start_session || !end_session ||
            !receive_packet || !release_packet || !alloc_send || !send_packet) {
            return std::unexpected(WintunFailure{WintunError::symbol_missing});
        }
        tun.close_adapter_ = to_raw_fn(close_adapter);
        tun.end_session_ = to_raw_fn(end_session);
        tun.receive_packet_ = to_raw_fn(receive_packet);
        tun.release_packet_ = to_raw_fn(release_packet);
        tun.alloc_send_ = to_raw_fn(alloc_send);
        tun.send_packet_ = to_raw_fn(send_packet);
        auto wname = to_wide(cfg.name);
        auto wtype = to_wide(cfg.tunnel_type.empty() ? cfg.name : cfg.tunnel_type);
        GUID const adapter_guid = derive_adapter_guid(cfg.name);
        tun.adapter_ = create_adapter(wname.c_str(), wtype.c_str(), &adapter_guid);
        if (!tun.adapter_)
            return std::unexpected(WintunFailure{std::error_code{static_cast<int>(::GetLastError()), std::system_category()}});
        tun.session_ = start_session(tun.adapter_, cfg.ring_capacity);
        if (!tun.session_)
            return std::unexpected(WintunFailure{std::error_code{static_cast<int>(::GetLastError()), std::system_category()}});
        if (auto get_luid = reinterpret_cast<GetAdapterLuidFn>(::GetProcAddress(dll, "WintunGetAdapterLUID"))) {
            ULONG64 raw_luid = 0;
            get_luid(tun.adapter_, &raw_luid);
            tun.luid_ = static_cast<std::uint64_t>(raw_luid);
        }
        if (auto get_ev = reinterpret_cast<GetReadWaitEventFn>(::GetProcAddress(dll, "WintunGetReadWaitEvent")))
            tun.read_event_ = static_cast<void*>(get_ev(tun.session_));
        return tun;
    }

    auto WindowsTun::adapter_name() const noexcept -> std::string_view {
        return name_;
    }

    auto WindowsTun::luid() const noexcept -> std::uint64_t {
        return luid_;
    }

    auto WindowsTun::read_wait_handle() const noexcept -> void* {
        return read_event_;
    }

    auto WindowsTun::wait_read(std::uint32_t timeout_ms) const noexcept -> bool {
        if (!read_event_) return false;
        return ::WaitForSingleObject(static_cast<HANDLE>(read_event_), timeout_ms) == WAIT_OBJECT_0;
    }

    auto WindowsTun::read_packet(std::span<std::uint8_t> out)
        -> std::expected<std::optional<std::size_t>, WintunFailure> {
        if (!session_ || !receive_packet_ || !release_packet_)
            return std::unexpected(WintunFailure{WintunError::invalid_state});
        DWORD sz = 0;
        BYTE* pkt = as_fn<ReceivePacketFn>(receive_packet_)(session_, &sz);
        if (!pkt) {
            DWORD err = ::GetLastError();
            if (err == ERROR_NO_MORE_ITEMS) return std::optional<std::size_t>{};
            return std::unexpected(WintunFailure{std::error_code{static_cast<int>(err), std::system_category()}});
        }
        std::optional<std::size_t> copied;
        if (sz <= out.size()) {
            std::copy_n(reinterpret_cast<std::uint8_t const*>(pkt), sz, out.begin());
            copied = sz;
        }
        as_fn<ReleaseReceivePacketFn>(release_packet_)(session_, pkt);
        if (!copied) return std::unexpected(WintunFailure{std::make_error_code(std::errc::message_size)});
        return copied;
    }

    auto WindowsTun::write_packet(std::span<std::uint8_t const> ip_packet) -> std::expected<void, WintunFailure> {
        if (!session_ || !alloc_send_ || !send_packet_)
            return std::unexpected(WintunFailure{WintunError::invalid_state});
        if (ip_packet.empty() || ip_packet.size() > 65535)
            return std::unexpected(WintunFailure{WintunError::invalid_state});
        BYTE* dst = as_fn<AllocateSendPacketFn>(alloc_send_)(session_, static_cast<DWORD>(ip_packet.size()));
        if (!dst) {
            DWORD err = ::GetLastError();
            if (err == ERROR_BUFFER_OVERFLOW)
                return std::unexpected(WintunFailure{std::make_error_code(std::errc::resource_unavailable_try_again)});
            return std::unexpected(WintunFailure{std::error_code{static_cast<int>(err), std::system_category()}});
        }
        std::copy_n(ip_packet.data(), ip_packet.size(), reinterpret_cast<std::uint8_t*>(dst));
        as_fn<SendPacketFn>(send_packet_)(session_, dst);
        return {};
    }

    auto WindowsTun::close() noexcept -> void {
        if (session_ && end_session_) {
            as_fn<EndSessionFn>(end_session_)(session_);
            session_ = nullptr;
        }
        read_event_ = nullptr;
        if (adapter_ && close_adapter_) {
            as_fn<CloseAdapterFn>(close_adapter_)(adapter_);
            adapter_ = nullptr;
        }
        if (dll_) {
            ::FreeLibrary(static_cast<HMODULE>(dll_));
            dll_ = nullptr;
        }
        close_adapter_ = nullptr;
        end_session_ = nullptr;
        receive_packet_ = nullptr;
        release_packet_ = nullptr;
        alloc_send_ = nullptr;
        send_packet_ = nullptr;
    }
}
