module dns.message_udp_listener;
import std;
import dns.message;
import dns.message_program;
import dns.message_cache;
import dns.policy;
import dns.corosio_resolver;
import rules;
import platform.socket_options;
import platform.udp_batch;
import capy;
import corosio;

namespace dns {
    namespace {
        auto transient_udp_backoff(std::error_code error) noexcept -> bool {
            return error == std::errc::no_buffer_space || error == std::errc::not_enough_memory;
        }
        auto transient_udp_recv_error(std::error_code error) noexcept -> bool {
            return error == std::errc::interrupted || error == std::errc::resource_unavailable_try_again ||
                error == std::errc::operation_would_block || error == std::errc::connection_reset ||
                error == std::errc::connection_refused || error == std::errc::host_unreachable ||
                error == std::errc::network_unreachable || error == std::errc::network_down ||
                error == std::errc::message_size || transient_udp_backoff(error);
        }
    }

    MessageUdpListener::Slot::Slot(corosio::io_context& context, std::span<policy::DnsRule const> rules,
        std::span<MessageUpstream const> upstreams, std::size_t fallback, QueryMessage query,
        InputBudget::Lease&& lease, corosio::endpoint endpoint, MessageCache* cache, bool disable_cache,
        MessageRuleSnapshot retained)
        : snapshot(std::move(retained)),
          program(context, snapshot.rules ? std::span<policy::DnsRule const>(*snapshot.rules) : rules,
              snapshot.resolver ? *snapshot.resolver : MessageUpstreamSnapshot{upstreams, fallback, cache, disable_cache},
              snapshot.view),
          request(std::in_place, std::move(lease), std::move(query)), peer(endpoint) {
        if (peer.address().is_v4()) {
            auto bytes = peer.address().to_v4().to_bytes();
            std::ranges::copy(bytes, source.begin());
            source_size = 4;
        } else {
            auto bytes = peer.address().to_v6().to_bytes();
            std::ranges::copy(bytes, source.begin());
            source_size = 16;
        }
    }

    auto MessageUdpListener::reap() -> void {
        std::erase_if(slots_, [](auto const& slot) { return !slot->active; });
        std::erase_if(errors_, [](auto const& slot) { return !slot->active; });
    }

    auto MessageUdpListener::send_error(ErrorSlot& slot) -> capy::task<> {
        auto deadline = Clock::now() + timeout_;
        auto [lock_error, lock] = co_await corosio::timeout(writer_.scoped_lock(), deadline);
        if (lock_error || stopped_) { if (!stopped_) ++send_failures_; co_return; }
        auto [error, sent] = co_await corosio::timeout(
            socket_.send_to(capy::const_buffer(slot.response.data(), slot.response.size()), slot.peer), deadline);
        if (!stopped_ && (error || sent != slot.response.size())) ++send_failures_;
    }

    auto MessageUdpListener::serve(Slot& slot) -> capy::task<> {
        auto& query = slot.request->query;
        policy::DnsContext input{.network = rules::Network::udp, .source_port = slot.peer.port(),
            .source_ip_bytes = std::span<std::uint8_t const>(slot.source).first(slot.source_size)};
        apply_snapshot_dns_context(input, slot.snapshot.dns_context);
        auto deadline = Clock::now() + timeout_;
        auto result = co_await slot.program.run(query, deadline, input);
        if (stopped_) co_return;
        if (!result) {
            if (result.error() == detail::ResolveError::canceled || result.error() == detail::ResolveError::policy_dropped) co_return;
            policy::PredefinedResponse failure;
            failure.rcode = result.error() == detail::ResolveError::invalid_request ? 1 :
                result.error() == detail::ResolveError::policy_rejected || result.error() == detail::ResolveError::refused ? 5 : 2;
            auto wire = synthetic_message(query, failure);
            if (!wire) co_return;
            result = std::move(*wire);
        }
        auto wire = udp_response_fits(query, std::move(*result));
        if (!wire) co_return;
        auto [lock_error, lock] = co_await corosio::timeout(writer_.scoped_lock(), deadline);
        if (lock_error || stopped_) { if (!stopped_) ++send_failures_; co_return; }
        slot.program.begin_send();
        auto [error, size] = co_await corosio::timeout(
            socket_.send_to(capy::const_buffer(wire->data(), wire->size()), slot.peer), deadline);
        if (!stopped_ && (error || size != wire->size())) ++send_failures_;
    }

    auto MessageUdpListener::receive(std::unique_ptr<std::uint8_t[]> storage, bool const* admitted) -> capy::task<> {
        struct Guard { MessageUdpListener& owner; ~Guard() { owner.input_.reset(); owner.receiving_ = false; } } guard{*this};
        while (!receive_stop_.stop_requested() && admitted && !*admitted) {
            auto [error] = co_await corosio::delay(std::chrono::milliseconds(1));
            if (error && !receive_stop_.stop_requested()) { io_failure_ = error; stop(); }
        }
        auto bytes = std::span(storage.get(), std::size_t{65535});
        while (!receive_stop_.stop_requested()) {
            corosio::endpoint peer;
            auto [error, size] = co_await socket_.recv_from(capy::mutable_buffer(bytes.data(), bytes.size()), peer);
            if (receive_stop_.stop_requested()) break;
            if (error) {
                if (transient_udp_recv_error(error)) {
                    if (transient_udp_backoff(error))
                        (void)co_await corosio::delay(std::chrono::milliseconds(5));
                    continue;
                }
                io_failure_ = error; stop(); break;
            }
            reap();
            if (size > bytes.size() || slots_.size() + errors_.size() >= limit_) { ++dropped_; continue; }
            auto query = parse_query(std::span(bytes).first(size));
            if (!query) {
                auto response = query_error_response(std::span(bytes).first(size));
                if (!response) { ++dropped_; continue; }
                auto slot = std::make_unique<ErrorSlot>(ErrorSlot{std::move(*response), peer});
                auto* ptr = slot.get();
                errors_.push_back(std::move(slot));
                try {
                    capy::run_async(context_.get_executor(), [ptr]() noexcept { ptr->active = false; },
                        [this, ptr](std::exception_ptr error) noexcept {
                            if (!failure_) failure_ = std::move(error);
                            ptr->active = false;
                            stop();
                        })(send_error(*ptr));
                } catch (...) { ptr->active = false; throw; }
                continue;
            }
            auto cost = listener_query_cost(*query);
            if (!cost) { ++dropped_; continue; }
            auto lease = query_budget_.acquire(*cost);
            if (!lease) { ++dropped_; continue; }
            auto snapshot = source_ ? source_() : MessageRuleSnapshot{};
            auto slot = std::make_unique<Slot>(context_, rules_, upstreams_, fallback_, std::move(*query),
                std::move(*lease), peer, cache_, disable_cache_, std::move(snapshot));
            auto* ptr = slot.get();
            slots_.push_back(std::move(slot));
            try {
                capy::run_async(context_.get_executor(), [ptr]() noexcept { ptr->finish(); },
                    [this, ptr](std::exception_ptr error) noexcept {
                        if (!failure_) failure_ = std::move(error);
                        ptr->program.cancel();
                        ptr->finish();
                        stop();
                    })(serve(*ptr));
            } catch (...) { ptr->program.cancel(); ptr->finish(); throw; }
        }
    }

    MessageUdpListener::MessageUdpListener(corosio::io_context& context, std::span<policy::DnsRule const> rules,
        std::span<MessageUpstream const> upstreams, std::size_t fallback, std::size_t limit,
        std::chrono::milliseconds timeout, MessageCache* cache, bool disable_cache, InputBudget* input_budget,
        InputBudget* query_budget, MessageRuleSource source)
        : context_(context), socket_(context), rules_(rules), upstreams_(upstreams), fallback_(fallback),
          limit_(limit), timeout_(timeout), cache_(cache), disable_cache_(disable_cache),
          input_budget_(input_budget ? *input_budget : default_input_budget()),
          query_budget_(query_budget ? *query_budget : default_listener_query_budget()),
          source_(std::move(source)) {}

    MessageUdpListener::~MessageUdpListener() {
        stop();
        if (!drained()) std::terminate();
    }

    auto MessageUdpListener::start(corosio::endpoint endpoint, bool const* admitted) -> std::error_code {
        auto resolver = source_ ? source_().resolver : nullptr;
        bool valid_upstream = resolver ? resolver->fallback < resolver->upstreams.size() : fallback_ < upstreams_.size();
        if (started_ || stopped_ || !limit_ || limit_ > 4096 || timeout_ <= std::chrono::milliseconds::zero() ||
            !valid_upstream)
            return std::make_error_code(std::errc::invalid_argument);
        auto input = input_budget_.acquire(65535);
        if (!input) return std::make_error_code(std::errc::no_buffer_space);
        if (auto error = socket_.open(endpoint.address().family())) return error;
        if (endpoint.is_v6()) {
            if (auto error = socket_.set_option(corosio::socket_option::v6_only(true))) {
                socket_.close();
                return error;
            }
        }
        if (auto error = socket_.bind(endpoint)) { socket_.close(); return error; }
        auto const native = platform::to_socket_handle(socket_.native_handle());
        platform::disable_udp_connreset(native);
        platform::tune_udp_buffers_native(native);
        started_ = true;
        receiving_ = true;
        input_.emplace(std::move(*input));
        try {
            auto storage = std::make_unique<std::uint8_t[]>(65535);
            capy::run_async(context_.get_executor(), receive_stop_.get_token(), [] {},
                [this](std::exception_ptr error) noexcept {
                    failure_ = std::move(error);
                    receiving_ = false;
                    stop();
                })(receive(std::move(storage), admitted));
        } catch (...) { input_.reset(); receiving_ = false; stop(); throw; }
        return {};
    }

    auto MessageUdpListener::local_endpoint() const -> corosio::endpoint { return socket_.local_endpoint(); }
    auto MessageUdpListener::begin_drain() noexcept -> void { receive_stop_.request_stop(); }
    auto MessageUdpListener::stop() noexcept -> void {
        if (std::exchange(stopped_, true)) return;
        begin_drain();
        for (auto& slot : slots_) slot->program.cancel();
        socket_.close();
    }
    auto MessageUdpListener::drained() noexcept -> bool { reap(); return !receiving_ && slots_.empty() && errors_.empty(); }
    auto MessageUdpListener::dropped() const noexcept -> std::uint64_t { return dropped_; }
    auto MessageUdpListener::send_failures() const noexcept -> std::uint64_t { return send_failures_; }
    auto MessageUdpListener::failure() const noexcept -> std::exception_ptr { return failure_; }
    auto MessageUdpListener::healthy() const noexcept -> bool { return started_ && !stopped_ && !failure_ && !io_failure_; }
}
