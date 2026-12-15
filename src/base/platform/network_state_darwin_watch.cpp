module;
#include <cerrno>
#include <cstdint>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <net/route.h>
#include <sys/socket.h>
#include <unistd.h>

module platform.network_state;
import std;

namespace platform::network::detail {
    namespace {
        using CFTypeRef = void const*;
        using CFStringRef = void const*;
        using CFArrayRef = void const*;
        using SCDynamicStoreRef = void const*;
        struct ScContext {
            long version;
            void* info;
            void const* (*retain)(void const*);
            void (*release)(void const*);
            CFStringRef (*copy_desc)(void const*);
        };
        using ScCallback = void (*)(SCDynamicStoreRef, CFArrayRef, void*);
        using CreateStoreFn = SCDynamicStoreRef (*)(void const*, CFStringRef, ScCallback, ScContext*);
        using SetKeysFn = unsigned char (*)(SCDynamicStoreRef, CFArrayRef, CFArrayRef);
        using SetQueueFn = unsigned char (*)(SCDynamicStoreRef, dispatch_queue_t);
        using StrCreateFn = CFStringRef (*)(void const*, char const*, std::uint32_t);
        using ArrCreateFn = CFArrayRef (*)(void const*, void const**, long, void const*);
        using ReleaseFn = void (*)(CFTypeRef);

        auto on_sc_change(SCDynamicStoreRef, CFArrayRef, void* info) noexcept -> void {
            if (auto* sig = static_cast<DarwinWatchSignal*>(info))
                sig->topology_dirty.store(true, std::memory_order_release);
        }

        auto noop_drain(void*) noexcept -> void {}
    }

    auto open_darwin_route_watch() noexcept -> int {
        int fd = ::socket(PF_ROUTE, SOCK_RAW, 0);
        if (fd < 0) return -1;
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0 ||
            ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }

    auto close_darwin_route_watch(int& fd) noexcept -> void {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }

    auto drain_darwin_route_watch(int fd, bool& saw_topology, bool& saw_neighbor) noexcept -> bool {
        if (fd < 0) return false;
        std::array<std::byte, 4096> buf{};
        for (int round = 0; round < 256; ++round) {
            auto n = ::read(fd, buf.data(), buf.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
                saw_topology = true;
                return false;
            }
            if (n == 0) return true;
            if (static_cast<std::size_t>(n) < sizeof(rt_msghdr)) {
                saw_topology = true;
                continue;
            }
            auto const* rtm = reinterpret_cast<rt_msghdr const*>(buf.data());
            switch (rtm->rtm_type) {
            case RTM_NEWADDR:
            case RTM_DELADDR:
            case RTM_IFINFO:
            case RTM_IFANNOUNCE:
                saw_topology = true;
                break;
            case RTM_ADD:
            case RTM_DELETE:
            case RTM_CHANGE:
            case RTM_REDIRECT:
                if ((rtm->rtm_flags & RTF_LLINFO) != 0) saw_neighbor = true;
                else saw_topology = true;
                break;
            default:
                break;
            }
        }
        saw_topology = true;
        return true;
    }

    auto start_darwin_sc_watch(DarwinWatchSignal& sig) noexcept -> void {
        static void* sc_lib = ::dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY | RTLD_LOCAL);
        static void* cf_lib = ::dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY | RTLD_LOCAL);
        if (!sc_lib || !cf_lib) return;
        auto create_store = reinterpret_cast<CreateStoreFn>(::dlsym(sc_lib, "SCDynamicStoreCreate"));
        auto set_keys = reinterpret_cast<SetKeysFn>(::dlsym(sc_lib, "SCDynamicStoreSetNotificationKeys"));
        auto set_queue = reinterpret_cast<SetQueueFn>(::dlsym(sc_lib, "SCDynamicStoreSetDispatchQueue"));
        auto str_create = reinterpret_cast<StrCreateFn>(::dlsym(cf_lib, "CFStringCreateWithCString"));
        auto arr_create = reinterpret_cast<ArrCreateFn>(::dlsym(cf_lib, "CFArrayCreate"));
        auto release = reinterpret_cast<ReleaseFn>(::dlsym(cf_lib, "CFRelease"));
        void const* array_cbs = ::dlsym(cf_lib, "kCFTypeArrayCallBacks");
        if (!create_store || !set_keys || !set_queue || !str_create || !arr_create || !release) return;

        constexpr std::uint32_t kUtf8 = 0x08000100u;
        CFStringRef name = str_create(nullptr, "nexus-netstate-watch", kUtf8);
        if (!name) return;
        ScContext ctx{0, &sig, nullptr, nullptr, nullptr};
        SCDynamicStoreRef store = create_store(nullptr, name, &on_sc_change, &ctx);
        release(name);
        if (!store) return;

        constexpr std::array<char const*, 3> kKeys{
            "State:/Network/Global/IPv4",
            "State:/Network/Global/IPv6",
            "State:/Network/Global/DNS",
        };
        constexpr std::array<char const*, 4> kPatterns{
            "State:/Network/Interface/.*/AirPort",
            "State:/Network/Interface/.*/Link",
            "State:/Network/Interface/.*/IPv4",
            "State:/Network/Interface/.*/IPv6",
        };
        std::array<CFStringRef, kKeys.size()> key_refs{};
        std::array<CFStringRef, kPatterns.size()> pat_refs{};
        bool ok = true;
        for (std::size_t i = 0; i < kKeys.size(); ++i) {
            key_refs[i] = str_create(nullptr, kKeys[i], kUtf8);
            ok &= (key_refs[i] != nullptr);
        }
        for (std::size_t i = 0; i < kPatterns.size(); ++i) {
            pat_refs[i] = str_create(nullptr, kPatterns[i], kUtf8);
            ok &= (pat_refs[i] != nullptr);
        }
        CFArrayRef keys_arr = ok ? arr_create(nullptr, key_refs.data(), static_cast<long>(key_refs.size()), array_cbs) : nullptr;
        CFArrayRef pats_arr = ok ? arr_create(nullptr, pat_refs.data(), static_cast<long>(pat_refs.size()), array_cbs) : nullptr;
        for (auto r : key_refs) if (r) release(r);
        for (auto r : pat_refs) if (r) release(r);

        dispatch_queue_t queue = (keys_arr && pats_arr && set_keys(store, keys_arr, pats_arr))
            ? ::dispatch_queue_create("nexus.netstate.watch", DISPATCH_QUEUE_SERIAL)
            : nullptr;
        if (keys_arr) release(keys_arr);
        if (pats_arr) release(pats_arr);
        if (!queue || !set_queue(store, queue)) {
            if (queue) ::dispatch_release(queue);
            release(store);
            return;
        }
        sig.sc_store = const_cast<void*>(store);
        sig.sc_queue = queue;
        sig.cf_release = release;
    }

    auto stop_darwin_sc_watch(DarwinWatchSignal& sig) noexcept -> void {
        if (sig.sc_store) {
            static void* sc_lib = ::dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY | RTLD_LOCAL);
            if (sc_lib) {
                if (auto set_queue = reinterpret_cast<SetQueueFn>(::dlsym(sc_lib, "SCDynamicStoreSetDispatchQueue")))
                    (void)set_queue(sig.sc_store, nullptr);
            }
        }
        if (sig.sc_queue) {
            auto queue = static_cast<dispatch_queue_t>(sig.sc_queue);
            ::dispatch_sync_f(queue, nullptr, &noop_drain);
            ::dispatch_release(queue);
            sig.sc_queue = nullptr;
        }
        if (sig.sc_store && sig.cf_release) {
            sig.cf_release(sig.sc_store);
            sig.sc_store = nullptr;
        }
        sig.cf_release = nullptr;
    }
}
