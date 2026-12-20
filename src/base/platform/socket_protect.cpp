module platform.socket_options;
import std;

#if defined(__ELF__) && (defined(__clang__) || defined(__GNUC__))
extern "C" __attribute__((weak)) void nexus_mimalloc_collect(bool force) noexcept;
#endif

namespace platform {
    namespace {
        struct ProtectSlot {
            std::mutex mutex;
            std::condition_variable cv;
            std::size_t inflight = 0;
            std::atomic<bool> active{false};
            ProtectFdCallback cb = nullptr;
            void* ctx = nullptr;
        };

        auto protect_slot() noexcept -> ProtectSlot& {
            static ProtectSlot slot;
            return slot;
        }
    }

    auto set_protect_fd_callback(ProtectFdCallback cb, void* ctx) noexcept -> void {
        auto& slot = protect_slot();
        std::unique_lock lock(slot.mutex);
        slot.cb = cb;
        slot.ctx = cb ? ctx : nullptr;
        slot.active.store(cb != nullptr, std::memory_order_release);
        slot.cv.wait(lock, [&] { return slot.inflight == 0; });
    }

    auto has_protect_fd_callback() noexcept -> bool {
        return protect_slot().active.load(std::memory_order_acquire);
    }

    auto invoke_protect_fd(int fd) noexcept -> std::error_code {
        if (!has_protect_fd_callback()) return {};
        auto& slot = protect_slot();
        ProtectFdCallback cb = nullptr;
        void* ctx = nullptr;
        {
            std::lock_guard lock(slot.mutex);
            cb = slot.cb;
            ctx = slot.ctx;
            if (!cb) return {};
            ++slot.inflight;
        }
        struct InflightGuard {
            ProtectSlot& s;
            ~InflightGuard() noexcept {
                std::lock_guard lock(s.mutex);
                if (--s.inflight == 0) s.cv.notify_all();
            }
        } guard{slot};
        int rc = cb(fd, ctx);
        if (rc == 0) return {};
        return rc > 0 ? std::error_code{rc, std::generic_category()}
                      : std::make_error_code(std::errc::operation_not_permitted);
    }

    namespace {
        struct ThreadReclaimRegistry {
            struct Hook {
                void (*fn)(void*) noexcept = nullptr;
                void* ctx = nullptr;
            };
            static constexpr std::size_t kMaxHooks = 32;
            std::array<Hook, kMaxHooks> hooks{};
            std::size_t count = 0;

            auto add(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
                if (!fn || count >= kMaxHooks) return;
                for (std::size_t i = 0; i < count; ++i)
                    if (hooks[i].fn == fn && hooks[i].ctx == ctx) return;
                hooks[count++] = {fn, ctx};
            }
            auto remove(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
                for (std::size_t i = 0; i < count; ++i) {
                    if (hooks[i].fn == fn && hooks[i].ctx == ctx) {
                        hooks[i] = hooks[--count];
                        hooks[count] = {};
                        return;
                    }
                }
            }
            auto run_all() noexcept -> void {
                for (std::size_t i = 0; i < count; ++i)
                    if (hooks[i].fn) hooks[i].fn(hooks[i].ctx);
            }
        };

        auto thread_reclaim_registry() noexcept -> ThreadReclaimRegistry& {
            thread_local ThreadReclaimRegistry registry;
            return registry;
        }
    }

    auto register_thread_reclaim_hook(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
        thread_reclaim_registry().add(fn, ctx);
    }

    auto unregister_thread_reclaim_hook(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
        thread_reclaim_registry().remove(fn, ctx);
    }

    auto reclaim_allocator_memory(bool force) noexcept -> void {
        thread_reclaim_registry().run_all();
#if defined(__ELF__) && (defined(__clang__) || defined(__GNUC__))
        if (nexus_mimalloc_collect) nexus_mimalloc_collect(force);
#else
        (void)force;
#endif
    }

    namespace network {
        auto retry_interface_error(std::error_code error) noexcept -> bool {
            return error == std::errc::network_unreachable || error == std::errc::host_unreachable ||
                error == std::errc::network_down || error == std::errc::no_such_device ||
                error == std::errc::address_not_available || error == std::errc::operation_not_permitted;
        }
    }

    auto SocketBinding::operator==(SocketBinding const& other) const noexcept -> bool {
        return bind_interface == other.bind_interface && inet4_bind_address == other.inet4_bind_address &&
            inet6_bind_address == other.inet6_bind_address && inet4_prefix == other.inet4_prefix &&
            inet6_prefix == other.inet6_prefix && routing_mark == other.routing_mark &&
            udp_bind_port == other.udp_bind_port && reuse_addr == other.reuse_addr &&
            udp_fragment == other.udp_fragment && network == other.network &&
            interface_index == other.interface_index && network_namespace == other.network_namespace &&
            protect_path == other.protect_path && auto_detect_interface == other.auto_detect_interface &&
            network_strategy == other.network_strategy && network_type == other.network_type;
    }

    auto SocketBinding::interface_name() const noexcept -> std::string_view {
        auto end = std::ranges::find(bind_interface, '\0');
        return {bind_interface.data(), static_cast<std::size_t>(end - bind_interface.begin())};
    }

    auto SocketBinding::configured() const noexcept -> bool {
        return !network_namespace.empty() || !protect_path.empty() || bind_interface.front() || network ||
            interface_index || inet4_bind_address || inet6_bind_address || routing_mark ||
            udp_bind_port.has_value() || reuse_addr.has_value() || udp_fragment.has_value() ||
            auto_detect_interface || network_strategy.has_value() || has_protect_fd_callback();
    }

    auto SocketBinding::valid() const noexcept -> bool {
        auto absolute_path = [](std::string const& path, std::size_t capacity) {
            return path.empty() || (path.front() == '/' && path.size() < capacity && path.find('\0') == path.npos);
        };
        if (inet4_prefix > 32 || inet6_prefix > 128 || (inet4_prefix != 32 && !inet4_bind_address) ||
            (inet6_prefix != 128 && !inet6_bind_address) || (uses_prefix() && !network_namespace.empty())) return false;
        if (!absolute_path(network_namespace, 4096) || !absolute_path(protect_path, 108) ||
            ((network || auto_detect_interface) && !network_namespace.empty())) return false;
        auto name = interface_name();
        if ((!name.empty() && (network || interface_index)) || (network && interface_index)) return false;
        auto bad_iface_char = [](unsigned char c) noexcept {
            if constexpr (host_os_name() == "windows") return c == '/' || c == ':' || c < 32 || c == 127;
            else return c == '/' || c == ':' || c <= 32 || c == 127;
        };
        if (name.size() == bind_interface.size() || name == "." || name == ".." ||
            (!name.empty() && (name.front() == ' ' || name.back() == ' ')) ||
            std::ranges::any_of(name, bad_iface_char))
            return false;
        return std::ranges::all_of(std::span(bind_interface).subspan(name.size()), [](auto c) { return c == '\0'; });
    }

    auto TcpSocketOptions::valid() const noexcept -> bool {
        auto seconds = [](auto value) { return !value || (*value >= 1 && *value <= 32767); };
        if (!binding.valid() || !seconds(keepalive_idle_seconds) || !seconds(keepalive_interval_seconds) ||
            (keepalive_count && (*keepalive_count < 1 || *keepalive_count > 127))) return false;
        return keepalive != false || (!keepalive_idle_seconds && !keepalive_interval_seconds && !keepalive_count);
    }
}
