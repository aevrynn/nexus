// Only listener setup and lifecycle cross the module boundary. The native UDP
// sockets, DNS bindings, session tables and per-packet path stay together.
export module cli.udp_dispatch;
import std;
import config;
import corosio;
import cli.dns_transports;
import relay;
import relay.module_loader;
import rules;

export namespace cli::udp_dispatch {
    using Users = std::shared_ptr<relay::ShadowsocksUserDirectory>;
    using Result = std::expected<void, std::string>;
    using Duration = std::chrono::milliseconds;
    using Retained = bool (*)(corosio::io_context const*) noexcept;

    struct Listener {
        virtual ~Listener() = default;
        virtual auto set_dynamic_users(Users) noexcept -> void = 0;
        virtual auto remember(std::size_t, std::span<std::uint8_t const>, std::span<relay::ShadowsocksUserKey const>) -> void = 0;
        virtual auto configure(config::Config const&, std::span<rules::ProgramRule const>, relay::Server*,
            std::span<relay::Server* const>, std::span<DnsProtection const>, relay::SharedWorkerPool*) -> Result = 0;
        virtual auto bind_shared_dns(relay::SharedDnsGeneration&, std::size_t, std::size_t) -> bool = 0;
        virtual auto start() -> Result = 0;
        virtual auto publish_admission() noexcept -> void = 0;
        virtual auto has_listeners() const noexcept -> bool = 0;
        virtual auto uses_shared_context() const noexcept -> bool = 0;
        virtual auto healthy() const noexcept -> bool = 0;
        virtual auto idle() const noexcept -> bool = 0;
        virtual auto drained() const noexcept -> bool = 0;
        virtual auto wait(Duration) const noexcept -> Duration = 0;
        virtual auto poll(Duration) -> void = 0;
        virtual auto stop() noexcept -> bool = 0;
        virtual auto retain_dns_owner(std::unique_ptr<relay::SharedDnsGeneration>) noexcept -> void = 0;
        virtual auto retain_server_owner(std::unique_ptr<relay::Server>) noexcept -> void = 0;
    };

    struct Factory {
        std::unique_ptr<Listener> (*create)(std::size_t, Listener const*, std::uint64_t);
        Retained retained;
    };

    class Dispatch {
        // The final context release check runs after the last listener dies.
        // It must not load the module for configurations that never used SS.
        static inline std::atomic<Retained> retained_{nullptr};
        std::unique_ptr<Listener> runtime_;
        Listener const* previous_ = nullptr;
        std::uint64_t generation_ = 0;
        Users users_;
        static auto lookup() -> std::expected<Factory, std::string> const& {
            static auto const api = relay::module_entry<Factory()>("shadowsocks", "nx_shadowsocks_udp")
                .transform([](auto fn) { return fn(); });
            return api;
        }
    public:
        auto stage_admission(Dispatch const* previous, std::uint64_t generation) noexcept -> void {
            previous_ = previous ? previous->runtime_.get() : nullptr;
            generation_ = generation;
        }
        auto resize(std::size_t count, bool enabled) -> void {
            auto const* previous = std::exchange(previous_, nullptr);
            // Carry the staged ingress through a generation with no SS listener.
            // A subsequent reload can reuse replay state and still-draining sockets.
            if (!enabled && !previous) return;
            auto const& api = lookup();
            if (!api) return; // configure reports the loader error.
            retained_.store(api->retained, std::memory_order_release);
            runtime_ = api->create(enabled ? count : 0, previous, generation_);
            if (users_) runtime_->set_dynamic_users(std::move(users_));
        }
        auto set_dynamic_users(Users users) noexcept -> void {
            if (runtime_) runtime_->set_dynamic_users(std::move(users));
            else users_ = std::move(users);
        }
        auto remember(std::size_t index, std::span<std::uint8_t const> bytes,
                      std::span<relay::ShadowsocksUserKey const> users) -> void {
            if (runtime_) runtime_->remember(index, bytes, users);
        }
        auto configure(config::Config const& cfg, std::span<rules::ProgramRule const> rules, relay::Server* parent,
                       std::span<relay::Server* const> traffic, std::span<DnsProtection const> protections,
                       relay::SharedWorkerPool* pool) -> Result {
            if (!runtime_) {
                auto const& api = lookup();
                return std::unexpected(api ? std::string("Shadowsocks UDP listener not initialized") : api.error());
            }
            return runtime_->configure(cfg, rules, parent, traffic, protections, pool);
        }
        auto bind_shared_dns(relay::SharedDnsGeneration& dns, std::size_t group, std::size_t reader) -> bool {
            return runtime_ && runtime_->bind_shared_dns(dns, group, reader);
        }
        auto start() -> Result { return runtime_ ? runtime_->start() : Result{}; }
        auto publish_admission() noexcept -> void { if (runtime_) runtime_->publish_admission(); }
        auto has_listeners() const noexcept -> bool { return runtime_ && runtime_->has_listeners(); }
        auto uses_shared_context() const noexcept -> bool { return runtime_ && runtime_->uses_shared_context(); }
        auto healthy() const noexcept -> bool { return !runtime_ || runtime_->healthy(); }
        auto failed() const noexcept -> bool { return !healthy(); }
        auto idle() const noexcept -> bool { return !runtime_ || runtime_->idle(); }
        auto drained() const noexcept -> bool { return !runtime_ || runtime_->drained(); }
        auto wait(Duration value) const noexcept -> Duration { return runtime_ ? runtime_->wait(value) : value; }
        auto poll(Duration wait = Duration(1)) -> void { if (runtime_) runtime_->poll(wait); }
        auto stop() noexcept -> bool { return !runtime_ || runtime_->stop(); }
        auto retain_dns_owner(std::unique_ptr<relay::SharedDnsGeneration> dns) noexcept -> void {
            if (runtime_) runtime_->retain_dns_owner(std::move(dns));
        }
        auto retain_server_owner(std::unique_ptr<relay::Server> server) noexcept -> void {
            if (runtime_) runtime_->retain_server_owner(std::move(server));
        }
        static auto has_retained_shared_context(corosio::io_context const* context) noexcept -> bool {
            auto retained = retained_.load(std::memory_order_acquire);
            return retained && retained(context);
        }
    };
}
