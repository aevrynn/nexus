module;
#include <nexus/protocol_plugin.h>
export module fixture.service;
import std;

namespace fixture {
    struct Service {
        bool fail, started = false;
        ~Service() { if (started) std::abort(); }
    };
    std::atomic<bool> running = false;

    auto configure(nx_host_v1 const* host, std::uint32_t role, char const* text, std::size_t length) noexcept -> void* {
        if (!host || host->version != NX_HOST_ABI || (role != NX_SERVICE && role != NX_INBOUND)) return nullptr;
        bool fail = role == NX_SERVICE && length && std::string_view{text, length} == "fail";
        if (length && !fail) return nullptr;
        return new Service{fail};
    }
    auto release(void* cfg) noexcept -> void { delete static_cast<Service*>(cfg); }

    auto start(void* cfg, void* context, nx_service_emit emit) noexcept -> int {
        auto& service = *static_cast<Service*>(cfg);
        if (service.started || !emit || std::getenv("NX_FIXTURE_CHECK")) std::abort();
        if (service.fail) {
            if (!running.load()) std::abort();
            return -1;
        }
        if (running.exchange(true)) std::abort();
        service.started = true;
        emit(context, NX_LOG_INFO, 42, 1);
        return NX_READY;
    }
    auto stop(void* cfg) noexcept -> void {
        auto& service = *static_cast<Service*>(cfg);
        if (!std::exchange(service.started, false) || !running.exchange(false)) std::abort();
    }
    auto open(void const*) noexcept -> void* {
        return running.load() ? new unsigned{} : nullptr;
    }
    auto close(void* session) noexcept -> void { delete static_cast<unsigned*>(session); }
    auto handshake(void* state, nx_destination*, std::uint8_t* buffer, std::size_t capacity,
                   std::size_t received, std::size_t* count) noexcept -> int {
        if (capacity != 4) return -1;
        switch ((*static_cast<unsigned*>(state))++) {
        case 0:
            *count = 4;
            return NX_READ;
        case 1:
            if (received != 4 || std::memcmp(buffer, "ping", 4)) return -1;
            std::memcpy(buffer, "pong", 4);
            *count = 4;
            return NX_WRITE;
        case 2: return NX_FINISH;
        default: std::abort();
        }
    }
    constexpr nx_service_v1 service{
        .version = NX_SERVICE_ABI, .size = sizeof(nx_service_v1), .start = start, .stop = stop,
    };
    constexpr nx_protocol_v4 entry{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_LOCAL_SERVICE | NX_SERVICE,
        .configure = configure, .release = release, .open = open, .close = close,
        .handshake = handshake, .handshake_capacity = 4, .service = &service, .name = "test-service",
    };

#ifdef NAMED_SERVICES
    auto select(char const* text, std::size_t size) noexcept -> nx_protocol_v4 const* {
        static std::atomic<bool> selected = false, managed = false;
        static constexpr nx_protocol_v4 manager{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_SERVICE,
            .configure = configure, .release = release, .service = &service, .name = "manager",
        };
        auto name = std::string_view{text, size};
        if (name == "test-service") {
            if (selected.exchange(true)) std::abort();
            return &entry;
        }
        if (name == "manager") {
            if (managed.exchange(true)) std::abort();
            return &manager;
        }
        if (name == "wrong") {
            static constexpr auto invalid = [] { auto api = entry; --api.size; return api; }();
            return &invalid;
        }
        if (name == "mismatch") return &entry;
        return nullptr;
    }
    constexpr nx_protocol_v4 directory{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .select_protocol = select, .name = "test-directory",
    };
#endif
}

NX_PLUGIN_ENTRY(service) {
    static std::atomic<bool> initialized = false;
    if (initialized.exchange(true)) std::abort();
#ifdef NAMED_SERVICES
    return &fixture::directory;
#else
    return &fixture::entry;
#endif
}
