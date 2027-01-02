module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_services.h>
export module plugin.reversetunnel.state;
import std;
import plugin.reversetunnel.io;
import plugin.reversetunnel.wire;

export namespace reverse_tunnel {
    struct Settings {
        bool server = true;
        nx_socket_address control{}, expose{}, target{};
        std::string token;
        std::size_t max_streams{};
        std::uint32_t heartbeat_ms = 30000;
    };

    struct State;
    struct Channel;
    struct Stream {
        std::uint32_t id;
        std::uint64_t socket{}, connecting{};
        std::deque<Lease> input;
        bool closed{}, writing{}, local_fin{}, remote_fin{}, send_closed{};

        explicit Stream(std::uint32_t stream, std::uint64_t handle = 0) : id(stream), socket(handle) {}

        auto close(Io&) noexcept -> void;
        static auto read(std::shared_ptr<Channel>, std::shared_ptr<Stream>) -> Running;
        static auto write(std::shared_ptr<Channel>, std::shared_ptr<Stream>) -> Running;
        static auto dial(std::shared_ptr<Channel>, std::shared_ptr<Stream>) -> Running;
    };

    struct Channel {
        State& owner;
        std::uint64_t socket;
        std::uint64_t pulse{};
        std::map<std::uint32_t, std::shared_ptr<Stream>> streams;
        std::deque<Lease> output;
        bool registered{}, closed{}, writing{}, rejected{};

        Channel(State& state, std::uint64_t handle) : owner(state), socket(handle) {}
        ~Channel();

        auto close() noexcept -> void;
        auto retire(Stream&, bool reset) noexcept -> void;
        auto finish(Stream&) noexcept -> void;
        auto add(Lease) -> bool;
        auto send(Kind, std::uint32_t = 0, std::span<std::uint8_t const> = {}) -> bool;
        auto receive(Header, std::span<std::uint8_t const>, Lease* owned = nullptr) -> bool;
        static auto write(std::shared_ptr<Channel>) -> Running;
        static auto read(std::shared_ptr<Channel>) -> Running;
        static auto heartbeat(std::shared_ptr<Channel>) -> Running;
    };

    struct State {
        Settings settings;
        nx_key_services_v1 const& keys;
        Io io;
        std::array<std::uint8_t, 32> token_digest{};
        std::map<std::uint64_t, std::shared_ptr<Channel>> channels;
        std::shared_ptr<Channel> active;
        std::uint64_t control_listener{}, expose_listener{};
        std::uint32_t next_stream = 1;
        void* context{};
        nx_service_emit emit{};

        State(nx_key_services_v1 const& host, nx_runtime_v1 const& runtime) : keys(host), io{runtime} {}
        ~State();

        auto bind(nx_task_scope*, std::uint64_t) noexcept -> int;
        auto start(std::uint64_t) noexcept -> void;
        auto stop() noexcept -> void;
        auto close_channels() noexcept -> void;
        auto registered(Channel&) noexcept -> void;
        auto channel_closed(Channel&, std::uint64_t) noexcept -> void;
        auto valid_token(std::span<std::uint8_t const>) const noexcept -> bool;
        auto log(std::uint32_t level, std::uint32_t event, std::uint64_t value = 0) const noexcept -> void;
        auto add_channel(std::uint64_t) noexcept -> void;
        auto add_stream(std::uint64_t) noexcept -> void;
        auto stream_limit(Channel const&) const noexcept -> bool;
        auto accept(std::uint64_t listener, bool control) -> Running;
        auto connect(bool wait) -> Running;
    };
}
