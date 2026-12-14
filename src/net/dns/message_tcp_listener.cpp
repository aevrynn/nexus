module dns.message_tcp_listener;
import std;
import dns.message_tcp;
import dns.message_program;
import dns.message_cache;
import dns.policy;
import rules;
import capy;
import corosio;

namespace dns {
    namespace {
        auto transient_accept_backoff(std::error_code error) noexcept -> bool {
            return error == std::errc::too_many_files_open ||
                error == std::errc::too_many_files_open_in_system ||
                error == std::errc::no_buffer_space || error == std::errc::not_enough_memory;
        }
        auto transient_accept_error(std::error_code error) noexcept -> bool {
            return error == std::errc::connection_aborted || error == std::errc::connection_reset ||
                error == std::errc::interrupted || error == std::errc::resource_unavailable_try_again ||
                error == std::errc::operation_would_block || error == std::errc::network_down ||
                error == std::errc::protocol_error || error == std::errc::no_protocol_option ||
                error == std::errc::host_unreachable || error == std::errc::operation_not_supported ||
                error == std::errc::network_unreachable || transient_accept_backoff(error);
        }
    }

    // Executor-owned listener. Stop cancels all borrowers; destruction is
    // permitted only after the accept task and every connection have joined.
    MessageTcpListener::Slot::Slot(corosio::tcp_socket peer, corosio::io_context& context,
        std::span<policy::DnsRule const> rules, std::span<MessageUpstream const> upstreams,
        std::size_t fallback, MessageCache* cache, bool disable_cache, InputBudget* input_budget,
        InputBudget* query_budget, MessageRuleSource const& rule_source)
        : socket(std::move(peer)),
          connection(socket, context, rules, upstreams, fallback, cache, disable_cache, input_budget, query_budget, &rule_source) {
        if (socket.is_open()) {
            auto const ep = socket.remote_endpoint();
            if (ep.port() != 0 || !ep.address().is_unspecified()) {
                source_port = ep.port();
                if (ep.address().is_v4()) {
                    auto const bytes = ep.address().to_v4().to_bytes();
                    std::ranges::copy(bytes, source.begin());
                    source_size = 4;
                } else {
                    auto const bytes = ep.address().to_v6().to_bytes();
                    std::ranges::copy(bytes, source.begin());
                    source_size = 16;
                }
            }
        }
    }

    auto MessageTcpListener::reap() -> void {
        std::erase_if(slots_, [](auto const& slot) { return !slot->active; });
    }

    auto MessageTcpListener::serve(Slot& slot, std::chrono::milliseconds timeout, std::size_t requests) -> capy::task<> {
        policy::DnsContext input{.network = rules::Network::tcp, .source_port = slot.source_port,
            .source_ip_bytes = std::span<std::uint8_t const>(slot.source).first(slot.source_size)};
        (void)co_await slot.connection.run(input, timeout, requests);
        slot.socket.close();
    }

    auto MessageTcpListener::accept_loop(bool const* admitted) -> capy::task<> {
        struct Guard { MessageTcpListener& owner; ~Guard() { owner.accepting_ = false; } } guard{*this};
        while (admitting_ && admitted && !*admitted) {
            auto [error] = co_await corosio::delay(std::chrono::milliseconds(1));
            if (error && admitting_) { io_failure_ = error; stop(); }
        }
        while (admitting_) {
            auto [error, peer] = co_await acceptor_.accept();
            if (!admitting_) break;
            if (error) {
                if (transient_accept_error(error)) {
                    if (transient_accept_backoff(error))
                        (void)co_await corosio::delay(std::chrono::milliseconds(5));
                    continue;
                }
                io_failure_ = error; stop(); break;
            }
            reap();
            if (slots_.size() >= limit_) { peer.close(); continue; }
            auto slot = std::make_unique<Slot>(std::move(peer), context_, rules_, upstreams_, fallback_,
                cache_, disable_cache_, input_budget_, query_budget_, source_);
            auto* ptr = slot.get();
            slots_.push_back(std::move(slot));
            try {
                capy::run_async(context_.get_executor(), [ptr]() noexcept { ptr->active = false; },
                    [this, ptr](std::exception_ptr error) noexcept {
                        if (!failure_) failure_ = std::move(error);
                        ptr->stop();
                        ptr->active = false;
                        stop();
                    })(serve(*ptr, timeout_, max_requests_));
            } catch (...) { ptr->stop(); ptr->active = false; throw; }
        }
    }

    MessageTcpListener::MessageTcpListener(corosio::io_context& context, std::span<policy::DnsRule const> rules,
        std::span<MessageUpstream const> upstreams, std::size_t fallback, std::size_t limit,
        std::chrono::milliseconds timeout, std::size_t max_requests, MessageCache* cache, bool disable_cache,
        InputBudget* input_budget, InputBudget* query_budget, MessageRuleSource source)
        : context_(context), acceptor_(context), rules_(rules), upstreams_(upstreams), fallback_(fallback),
          limit_(limit), max_requests_(max_requests), cache_(cache), disable_cache_(disable_cache),
          input_budget_(input_budget), query_budget_(query_budget), timeout_(timeout), source_(std::move(source)) {}

    MessageTcpListener::~MessageTcpListener() {
        stop();
        if (!drained()) std::terminate();
    }

    auto MessageTcpListener::start(corosio::endpoint endpoint, bool const* admitted) -> std::error_code {
        auto resolver = source_ ? source_().resolver : nullptr;
        bool valid_upstream = resolver ? resolver->fallback < resolver->upstreams.size() : fallback_ < upstreams_.size();
        if (started_ || stopped_ || !limit_ || limit_ > 4096 || !max_requests_ || max_requests_ > 1024 ||
            timeout_ <= std::chrono::milliseconds::zero() || !valid_upstream)
            return std::make_error_code(std::errc::invalid_argument);
        if (auto error = acceptor_.open(endpoint.address().family())) return error;
        if (auto error = corosio::set_listener_address_reuse(acceptor_)) {
            acceptor_.close();
            return error;
        }
        if (endpoint.is_v6()) {
            if (auto error = acceptor_.set_option(corosio::socket_option::v6_only(true))) {
                acceptor_.close();
                return error;
            }
        }
        if (auto error = acceptor_.bind(endpoint)) { acceptor_.close(); return error; }
        if (auto error = acceptor_.listen()) { acceptor_.close(); return error; }
        started_ = true;
        admitting_ = true;
        accepting_ = true;
        try {
            capy::run_async(context_.get_executor(), [] {},
                [this](std::exception_ptr error) noexcept {
                    failure_ = std::move(error);
                    accepting_ = false;
                    stop();
                })(accept_loop(admitted));
        } catch (...) { accepting_ = false; stop(); throw; }
        return {};
    }

    auto MessageTcpListener::local_endpoint() const -> corosio::endpoint { return acceptor_.local_endpoint(); }
    auto MessageTcpListener::begin_drain() noexcept -> void {
        if (std::exchange(admitting_, false)) acceptor_.close();
    }
    auto MessageTcpListener::stop() noexcept -> void {
        if (std::exchange(stopped_, true)) return;
        begin_drain();
        for (auto& slot : slots_) slot->stop();
    }
    auto MessageTcpListener::drained() noexcept -> bool { reap(); return !accepting_ && slots_.empty(); }
    auto MessageTcpListener::failure() const noexcept -> std::exception_ptr { return failure_; }
    auto MessageTcpListener::healthy() const noexcept -> bool { return started_ && !stopped_ && !failure_ && !io_failure_; }
}
