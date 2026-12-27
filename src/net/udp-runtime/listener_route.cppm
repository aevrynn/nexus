// Ordered routing & DNS launch helpers for BasicUdpListener.
export module ss_udp.listener_route;
import std;
import functional;
import capy;
import corosio;
import dns.corosio_local;
import dns.policy;
import rules;
import ss_udp.ordered_route;
export import ss_udp.resolve;

export namespace shadowsocks::detail {
    enum class UdpTunnelReplyResult { delivered, dropped, busy, error };
    // A listener can retire independently of the shared sender. Keep its slots
    // linked until both I/O completions have released their listener references.
    // All operations, including cancellation, run on the same executor.
    class UdpTunnelReplySink {
        using Queue = functional::move_only_function<UdpTunnelReplyResult(UdpSessionHandle const&, UdpPeer,
            std::span<std::uint8_t const>, std::size_t)>;
    public:
        class Link {
            friend class UdpTunnelReplySink;
            UdpTunnelReplySink* sink_ = nullptr;
            Link *prev_ = nullptr, *next_ = nullptr;
            void (*cancel_)(Link&) noexcept = nullptr;
            bool waiting_ = false, interrupted_ = false;
        public:
            Link() = default;
            Link(Link const&) = delete;
            auto operator=(Link const&) -> Link& = delete;
            ~Link() { detach(); }

            auto attach(UdpTunnelReplySink& sink, void (*cancel)(Link&) noexcept) noexcept -> void {
                sink_ = &sink;
                cancel_ = cancel;
                next_ = sink.head_;
                if (next_) next_->prev_ = this;
                sink.head_ = this;
            }
            auto detach() noexcept -> void {
                if (!sink_) return;
                if (prev_) prev_->next_ = next_;
                else sink_->head_ = next_;
                if (next_) next_->prev_ = prev_;
                sink_ = nullptr;
                prev_ = next_ = nullptr;
            }
            auto interrupt() noexcept -> void {
                interrupted_ = true;
                if (waiting_) sink_->space.set();
            }
            auto resume_replies() noexcept -> void { interrupted_ = false; }

            auto deliver(UdpSessionHandle const& session, UdpPeer source, std::span<std::uint8_t const> payload,
                         std::size_t outbound, std::chrono::steady_clock::time_point& touched) -> capy::task<bool> {
                while (!interrupted_) {
                    auto result = sink_->queue_(session, source, payload, outbound);
                    if (result == UdpTunnelReplyResult::error) break;
                    if (result != UdpTunnelReplyResult::busy) {
                        touched = std::chrono::steady_clock::now();
                        co_return true;
                    }
                    // A busy enqueue never suspends. Only a completion or an
                    // interrupt can change readiness after this point.
                    sink_->space.clear();
                    waiting_ = true;
                    auto [error] = co_await sink_->space.wait();
                    waiting_ = false;
                    if (error) break;
                }
                co_return false;
            }
        };
        capy::async_event space;
        explicit UdpTunnelReplySink(Queue queue) : queue_(std::move(queue)) {}
        [[nodiscard]] auto drained() const noexcept -> bool { return !head_; }
        auto stop() noexcept -> void {
            for (auto* link = head_; link;) {
                auto* next = link->next_; // An idle slot may detach during cancel.
                link->cancel_(*link);
                link = next;
            }
            space.set();
        }
    private:
        Queue queue_;
        Link* head_ = nullptr;
    };

    struct UdpOrderedRouting {
        std::shared_ptr<rules::RouteProgram const> program;
        std::size_t fallback = 0;
        bool skip_unknown = false;
        std::chrono::milliseconds sniff_timeout{300};
        functional::move_only_function<bool(std::size_t) const> allows;
        functional::move_only_function<std::expected<void, UdpResolveError>(udp_io::io_context&, UdpDispatcher&, std::uint64_t, std::size_t,
            std::span<UdpPeer const>, std::optional<std::string_view>, std::chrono::steady_clock::time_point, UdpTunnelReplySink&) const> send;
        functional::move_only_function<void() const> stop;
        functional::move_only_function<bool() const> drained;
        functional::move_only_function<void() const> finish;
        std::uint32_t sniff_max_packets = 16;
        std::uint32_t sniff_max_bytes = 65535;
        std::uint32_t sniff_max_flows = 0;
    };

    struct ListenerRouteOps {
        template<class Listener>
        static auto advance_ordered(Listener& owner, OrderedUdpDecision& decision, std::uint64_t token,
            std::chrono::steady_clock::time_point& deadline) -> std::expected<UdpResolvedAction, UdpResolveError> {
            using Clock = std::chrono::steady_clock;
            auto fail = [&](UdpResolveError error) -> std::expected<UdpResolvedAction, UdpResolveError> {
                (void)owner.sniff_owner_->complete(token);
                return std::unexpected(error);
            };
            auto now = Clock::now();
            if (owner.stopped_ || now >= deadline) return fail(UdpResolveError::canceled);
            auto packet = owner.state_.dispatcher().pending_packet(token);
            if (!packet) return fail(UdpResolveError::state);
            auto step = decision.next(packet->packet.payload, true);
            deadline = std::min(deadline, decision.limit());
            if (Clock::now() >= deadline) return fail(UdpResolveError::canceled);
            if (step.stop == OrderedUdpStop::sniff_wait) {
                if (!owner.sniff_owner_->wait(token, now)) return fail(UdpResolveError::state);
                return UdpResolvedAction::complete;
            }
            if (step.stop == OrderedUdpStop::resolve) return UdpResolvedAction::resolve_again;
            if (step.stop != OrderedUdpStop::route || !owner.ordered_->allows(step.outbound))
                return fail(UdpResolveError::dispatch);
            if (decision.needs_resolution()) {
                if (!decision.resolve_selected()) return fail(UdpResolveError::state);
                return UdpResolvedAction::resolve_again;
            }
            auto sent = owner.ordered_->send(owner.context_, owner.state_.dispatcher(), token, step.outbound,
                decision.candidates(), decision.inbound(), deadline, owner.replies_);
            (void)owner.sniff_owner_->complete(token);
            if (!sent) return std::unexpected(sent.error());
            return UdpResolvedAction::complete;
        }

        template<class Listener>
        static auto start_resolution(Listener& owner, UdpPendingView pending, net::UdpTarget target,
            std::optional<std::string_view> inbound, std::chrono::steady_clock::time_point deadline,
            std::shared_ptr<OrderedUdpDecision> decision = {}) -> bool {
            using Clock = std::chrono::steady_clock;
            if (target.kind != net::UdpTargetKind::domain) return false;
            auto name = std::string_view(reinterpret_cast<char const*>(target.address.data()), target.address.size());
            UdpResolvePlan plan{owner.upstream_, 1, owner.dns_options_.tcp_only, {}};
            std::optional<UdpResolvePlan> alternate;
            std::optional<dns::detail::FamilyCachePolicy> cache_policy;
            auto family = owner.dns_options_.strategy;
#ifdef NEXUS_DNS_RESPONSE
            UdpResponseRouting const* response_routing = nullptr;
            UdpResponseContext response_context{};
#endif
            if (owner.dns_routing_) {
                auto const& source = pending.packet.source;
                auto types = dns::detail::address_types(family);
                auto count = dns::detail::address_type_count(family);
                auto auth_user = pending.packet.auth_user;
                policy::DnsContext input{.network = rules::Network::udp, .source_port = source.port,
                    .source_ip_bytes = std::span(source.address).first(source.family == 4 ? 4 : 16),
                    .inbound = inbound, .auth_user = auth_user};
#ifdef NEXUS_DNS_RESPONSE
                if (owner.has_response_program_) {
                    for (unsigned i = 0; i < count; ++i)
                        if (policy::dns_preflight_reject(owner.dns_routing_->rules, name, types[i], input)) return false;
                    response_routing = &*owner.dns_routing_;
                    response_context.source = source.address;
                    response_context.size = source.family == 4 ? 4 : 16;
                    response_context.port = source.port;
                    response_context.inbound = inbound;
                    response_context.auth_user = auth_user;
                } else {
#endif
                    auto select = [&](std::uint16_t qt) {
                        return policy::select_question_dns_action(owner.dns_routing_->rules, name, qt,
                            owner.dns_routing_->fallback, owner.dns_options_.disable_cache, input);
                    };
                    auto selected = select(types[0]);
                    auto second = count == 2 ? select(types[1]) : selected;
                    if (selected.action != policy::DnsAction::route || second.action != policy::DnsAction::route)
                        return false;
                    if (selected.strategy && (count == 1 || selected.strategy == second.strategy)) {
                        using S = rules::DnsRuleStrategy;
                        using F = dns::detail::AddressStrategy;
                        auto reordered = *selected.strategy == S::prefer_ipv4 ? F::prefer_ipv4 :
                            *selected.strategy == S::prefer_ipv6 ? F::prefer_ipv6 :
                            *selected.strategy == S::ipv4_only ? F::ipv4_only : F::ipv6_only;
                        if (reordered != family) {
                            auto old_first = types[0];
                            auto old_count = count;
                            family = reordered;
                            types = dns::detail::address_types(family);
                            count = dns::detail::address_type_count(family);
                            if (old_count == 2 && types[0] != old_first) std::swap(selected, second);
                            else if (old_count == 1) {
                                if (count == 2) {
                                    if (types[0] == old_first) second = select(types[1]);
                                    else { second = selected; selected = select(types[0]); }
                                } else {
                                    selected = select(types[0]);
                                    second = selected;
                                }
                                if (selected.action != policy::DnsAction::route || second.action != policy::DnsAction::route)
                                    return false;
                            }
                            if (count == 1) second = selected;
                        }
                    }
                    auto want = [](std::uint16_t qt, policy::DnsDecision const& dec) noexcept {
                        return !dec.strategy ||
                            !((*dec.strategy == rules::DnsRuleStrategy::ipv4_only && qt == 28) ||
                              (*dec.strategy == rules::DnsRuleStrategy::ipv6_only && qt == 1));
                    };
                    if (count == 2) {
                        bool w0 = want(types[0], selected), w1 = want(types[1], second);
                        if (!w0 && !w1) return false;
                        if (!w0) {
                            types[0] = types[1]; selected = second; count = 1;
                            family = types[0] == 1 ? dns::detail::AddressStrategy::ipv4_only : dns::detail::AddressStrategy::ipv6_only;
                        } else if (!w1) {
                            count = 1; second = selected;
                            family = types[0] == 1 ? dns::detail::AddressStrategy::ipv4_only : dns::detail::AddressStrategy::ipv6_only;
                        }
                    } else if (!want(types[0], selected)) {
                        return false;
                    }
                    cache_policy.emplace();
                    (*cache_policy)[types[0] == 1 ? 0 : 1] = selected.disable_cache;
                    if (count == 2) (*cache_policy)[types[1] == 1 ? 0 : 1] = second.disable_cache;
                    plan = owner.dns_plan(selected.server);
                    plan.rule_scope = 0u;
                    if (count == 2 && second.server != selected.server) {
                        alternate = owner.dns_plan(second.server);
                        alternate->rule_scope = 0u;
                    }
#ifdef NEXUS_DNS_RESPONSE
                }
#endif
            }
            UdpResolvedHandler handler;
            if (decision)
                handler = [&owner, decision](std::uint64_t token, std::span<UdpPeer const> candidates,
                    Clock::time_point& deadline_ref) -> std::expected<UdpResolvedAction, UdpResolveError> {
                    if (!decision->supply(candidates)) {
                        (void)owner.sniff_owner_->complete(token);
                        return std::unexpected(UdpResolveError::state);
                    }
                    return advance_ordered(owner, *decision, token, deadline_ref);
                };
            // Only the name must survive cancellation of the pending datagram.
            auto started = owner.resolver_.start({pending.token, std::string(name), target.port},
                plan.upstream, plan.view, Clock::now(), deadline,
                family, plan.tcp, owner.dns_options_.disable_cache, owner.dns_options_.edns,
                std::move(plan.hops), std::move(alternate), cache_policy
#ifdef NEXUS_DNS_RESPONSE
                , response_routing, response_context
#endif
                , std::move(handler), plan.rule_scope);
            return started.has_value();
        }

        template<class Listener>
        static auto drain_ordered(Listener& owner) -> void {
            using Clock = std::chrono::steady_clock;
            auto busy = [&owner](std::uint64_t token) { return owner.resolver_.busy(token); };
            while (!owner.stopped_) {
                auto ready = owner.sniff_owner_->pop(Clock::now(), busy);
                if (!ready) break;
                struct Guard {
                    Listener& owner;
                    std::uint64_t token;
                    bool transferred = false;
                    ~Guard() {
                        if (!transferred) {
                            (void)owner.sniff_owner_->complete(token);
                            (void)owner.state_.dispatcher().cancel(token);
                        }
                    }
                } guard{owner, ready->token};
                auto result = advance_ordered(owner, *ready->decision, ready->token, ready->deadline);
                if (!result) continue;
                if (*result == UdpResolvedAction::complete) { guard.transferred = true; continue; }
                auto packet = owner.state_.dispatcher().pending_packet(ready->token);
                if (!packet) continue;
                guard.transferred = start_resolution(owner, {ready->token, *packet}, udp_target(packet->packet.address),
                    ready->decision->inbound(), ready->deadline, ready->decision);
            }
        }
    };
}
