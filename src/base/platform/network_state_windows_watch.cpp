module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <wlanapi.h>

module platform.network_state;
import std;

namespace platform::network::detail {
    namespace {
        VOID NETIOAPI_API_ on_iface_change(PVOID ctx, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
            if (auto* sig = static_cast<WindowsWatchSignal*>(ctx))
                sig->topology_dirty.store(true, std::memory_order_release);
        }

        VOID NETIOAPI_API_ on_addr_change(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
            if (auto* sig = static_cast<WindowsWatchSignal*>(ctx))
                sig->topology_dirty.store(true, std::memory_order_release);
        }

        VOID NETIOAPI_API_ on_route_change(PVOID ctx, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
            if (auto* sig = static_cast<WindowsWatchSignal*>(ctx))
                sig->topology_dirty.store(true, std::memory_order_release);
        }

        VOID WINAPI on_wlan_change(PWLAN_NOTIFICATION_DATA data, PVOID ctx) {
            if (!data || !ctx || data->NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM) return;
            switch (data->NotificationCode) {
            case wlan_notification_acm_connection_complete:
            case wlan_notification_acm_disconnected:
            case wlan_notification_acm_interface_arrival:
            case wlan_notification_acm_interface_removal:
            case wlan_notification_acm_network_available:
            case wlan_notification_acm_network_not_available:
                static_cast<WindowsWatchSignal*>(ctx)->topology_dirty.store(true, std::memory_order_release);
                break;
            default:
                break;
            }
        }
    }

    auto start_windows_watch(WindowsWatchSignal& sig) noexcept -> void {
        HANDLE ih = nullptr, ah = nullptr, rh = nullptr;
        if (::NotifyIpInterfaceChange(AF_UNSPEC, &on_iface_change, &sig, FALSE, &ih) == NO_ERROR)
            sig.iface_handle = ih;
        if (::NotifyUnicastIpAddressChange(AF_UNSPEC, &on_addr_change, &sig, FALSE, &ah) == NO_ERROR)
            sig.addr_handle = ah;
        if (::NotifyRouteChange2(AF_UNSPEC, &on_route_change, &sig, FALSE, &rh) == NO_ERROR)
            sig.route_handle = rh;

        HMODULE dll = ::LoadLibraryExW(L"wlanapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!dll) return;
        using OpenFn = DWORD(WINAPI*)(DWORD, PVOID, PDWORD, PHANDLE);
        using CloseFn = DWORD(WINAPI*)(HANDLE, PVOID);
        using RegFn = DWORD(WINAPI*)(HANDLE, DWORD, BOOL, WLAN_NOTIFICATION_CALLBACK, PVOID, PVOID, PDWORD);
        auto open_fn = reinterpret_cast<OpenFn>(::GetProcAddress(dll, "WlanOpenHandle"));
        auto close_fn = reinterpret_cast<CloseFn>(::GetProcAddress(dll, "WlanCloseHandle"));
        auto reg_fn = reinterpret_cast<RegFn>(::GetProcAddress(dll, "WlanRegisterNotification"));
        if (!open_fn || !close_fn || !reg_fn) {
            ::FreeLibrary(dll);
            return;
        }
        DWORD ver = 0;
        HANDLE client = nullptr;
        if (open_fn(2, nullptr, &ver, &client) != ERROR_SUCCESS || !client) {
            ::FreeLibrary(dll);
            return;
        }
        if (reg_fn(client, WLAN_NOTIFICATION_SOURCE_ACM, TRUE, &on_wlan_change, &sig, nullptr, nullptr) != ERROR_SUCCESS) {
            close_fn(client, nullptr);
            ::FreeLibrary(dll);
            return;
        }
        sig.wlan_dll = dll;
        sig.wlan_client = client;
    }

    auto stop_windows_watch(WindowsWatchSignal& sig) noexcept -> void {
        if (sig.iface_handle) { ::CancelMibChangeNotify2(static_cast<HANDLE>(sig.iface_handle)); sig.iface_handle = nullptr; }
        if (sig.addr_handle) { ::CancelMibChangeNotify2(static_cast<HANDLE>(sig.addr_handle)); sig.addr_handle = nullptr; }
        if (sig.route_handle) { ::CancelMibChangeNotify2(static_cast<HANDLE>(sig.route_handle)); sig.route_handle = nullptr; }
        if (sig.wlan_dll) {
            auto dll = static_cast<HMODULE>(sig.wlan_dll);
            if (sig.wlan_client) {
                using RegFn = DWORD(WINAPI*)(HANDLE, DWORD, BOOL, WLAN_NOTIFICATION_CALLBACK, PVOID, PVOID, PDWORD);
                using CloseFn = DWORD(WINAPI*)(HANDLE, PVOID);
                if (auto reg_fn = reinterpret_cast<RegFn>(::GetProcAddress(dll, "WlanRegisterNotification")))
                    (void)reg_fn(static_cast<HANDLE>(sig.wlan_client), WLAN_NOTIFICATION_SOURCE_NONE, TRUE, nullptr, nullptr, nullptr, nullptr);
                if (auto close_fn = reinterpret_cast<CloseFn>(::GetProcAddress(dll, "WlanCloseHandle")))
                    (void)close_fn(static_cast<HANDLE>(sig.wlan_client), nullptr);
                sig.wlan_client = nullptr;
            }
            ::FreeLibrary(dll);
            sig.wlan_dll = nullptr;
        }
    }
}
