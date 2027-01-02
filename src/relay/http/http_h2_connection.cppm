module relay:http_h2_connection;
import std;
import http2.client;
import http2.client_channel;
import tls.byte_stream;
import capy;
import corosio;

namespace relay::http_stream {
    using H2Clock = std::chrono::steady_clock;
    template<class Connector, bool Detachable = true>
    class OwnedH2Connection {
    public:
        using Stream = tls::detail::ByteStream<typename Connector::Socket>;
        using Client = http2::Client;
        using Channel = http2::ClientChannel<Stream>;

    private:
        std::conditional_t<Detachable, std::unique_ptr<Connector>, std::optional<Connector>> connector_;
        std::optional<Stream> stream_;
        std::optional<Channel> channel_;
        bool starting_ = false, running_ = false, stopped_ = false, canceled_ = false;
        std::size_t leased_ = 0;
        unsigned active_calls_ = 0;

        auto clear() noexcept -> void {
            if (active_calls_ > 1 || starting_ || running_ || leased_ || !canceled_) return;
            channel_.reset();
            stream_.reset();
            connector_.reset();
        }
        struct Call {
            OwnedH2Connection& owner;
            explicit Call(OwnedH2Connection& v) noexcept : owner(v) { ++owner.active_calls_; }
            ~Call() { owner.clear(); --owner.active_calls_; }
        };
        struct StartGuard {
            OwnedH2Connection& owner;
            bool done = false;
            ~StartGuard() { Call call(owner); owner.starting_ = false; if (!done) owner.stop(); }
        };
        struct RootGuard {
            OwnedH2Connection* owner;
            explicit RootGuard(OwnedH2Connection& v) noexcept : owner(&v) {}
            RootGuard(RootGuard const&) = delete;
            RootGuard(RootGuard&& o) noexcept : owner(std::exchange(o.owner, nullptr)) {}
            ~RootGuard() { if (owner) { Call call(*owner); owner->stop(); owner->running_ = false; } }
        };
        static auto root(RootGuard guard) -> capy::task<> {
            (void)co_await guard.owner->channel_->run();
        }

    public:
        template<class... Args>
        explicit OwnedH2Connection(Args&&... args) requires Detachable
            : connector_(std::make_unique<Connector>(std::forward<Args>(args)...)) {}
        template<class... Args>
        explicit OwnedH2Connection(Args&&... args) requires (!Detachable)
            : connector_(std::in_place, std::forward<Args>(args)...) {}
        ~OwnedH2Connection() {
            if (starting_ || running_ || leased_ || active_calls_) std::terminate();
            stop();
            clear();
        }
        OwnedH2Connection(OwnedH2Connection const&) = delete;
        auto operator=(OwnedH2Connection const&) -> OwnedH2Connection& = delete;

        auto acquired() noexcept -> void { ++leased_; }
        auto released() noexcept -> void { Call call(*this); --leased_; }
        auto cancel() noexcept -> void {
            if (channel_ && !stopped_ && !channel_->failure() && channel_->shutdown()) return;
            stop();
        }
        auto stop() noexcept -> void {
            Call call(*this);
            stopped_ = canceled_ = true;
            if (channel_) channel_->cancel();
            if (connector_) connector_->cancel();
        }
        auto usable() const noexcept -> bool {
            return !canceled_ && !stopped_ && channel_ && !channel_->finished() && !channel_->draining();
        }
        auto leased_count() const noexcept -> std::size_t { return leased_; }
        auto available() const noexcept -> bool { return usable() && channel_->available(); }
        auto drained() const noexcept -> bool { return !starting_ && !running_ && !leased_ && !active_calls_; }
        auto connector() noexcept -> Connector* { return connector_ ? &*connector_ : nullptr; }
        auto channel() noexcept -> Channel* { return channel_ ? &*channel_ : nullptr; }

        enum class StartResult { connected, non_h2_tls, failed, timeout };

        auto start(H2Clock::time_point deadline, http2::ClientLimits limits) -> capy::task<StartResult> {
            if (H2Clock::now() >= deadline) co_return StartResult::timeout;
            if (starting_ || running_ || channel_ || canceled_ || !connector_) co_return StartResult::failed;
            starting_ = true;
            StartGuard guard{*this};
            if (!co_await connector_->connect(deadline) || canceled_)
                co_return H2Clock::now() >= deadline ? StartResult::timeout : StartResult::failed;
            if (connector_->negotiated_alpn() != "h2") {
                guard.done = true;
                co_return StartResult::non_h2_tls;
            }
            co_return finish_adopt_connected(guard, deadline, limits);
        }

    private:
        auto finish_adopt_connected(StartGuard& guard, H2Clock::time_point deadline,
            http2::ClientLimits limits) -> StartResult {
            if (H2Clock::now() >= deadline) return StartResult::timeout;
            auto* app = connector_->application();
            if (!app) return StartResult::failed;
            auto client = Client::create(limits);
            if (!client) return StartResult::failed;
            stream_.emplace(*app);
            channel_.emplace(*stream_, std::move(*client));
            guard.done = true;
            return StartResult::connected;
        }

    public:
        auto take_non_h2_connector() noexcept -> std::unique_ptr<Connector> requires Detachable {
            if (running_ || channel_) return nullptr;
            canceled_ = stopped_ = true;
            return std::move(connector_);
        }

        auto run(corosio::io_context& context) -> bool {
            if (starting_ || running_ || !usable()) return false;
            running_ = true;
            try {
                capy::run_async(context.get_executor(), [] {}, [this](std::exception_ptr) noexcept { stop(); })(root(RootGuard(*this)));
            } catch (...) {
                running_ = false;
                stop();
                throw;
            }
            return true;
        }
    };
}
