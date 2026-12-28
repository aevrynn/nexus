export module sniff.route_tcp;
import std;
import rules;
import sniff.tcp;
import sniff.tcp_io;
import capy;
import corosio;

export namespace sniff {
    // Own the exact DNS candidate order for the lifetime of rule evaluation.
    // 8-entry SBO inline fast-path (0 heap alloc for typical DNS responses),
    // dynamically spills for larger responses. max_candidates == 0 means unbounded
    // (aligned with sing-box).
    class RouteCandidates {
        static constexpr std::size_t kInlineCapacity = 8;
        std::size_t max_candidates_ = 0;
        std::array<rules::ProgramAddress, kInlineCapacity> inline_{};
        std::unique_ptr<rules::ProgramAddress[]> addresses_;
        std::size_t size_=0;
        bool resolved_=false;
    public:
        explicit RouteCandidates(std::size_t max_candidates = 0) noexcept : max_candidates_(max_candidates) {}
        RouteCandidates(RouteCandidates const&)=delete;
        auto operator=(RouteCandidates const&) -> RouteCandidates& = delete;
        [[nodiscard]] auto assign(std::span<corosio::endpoint const> endpoints,rules::ProgramInput& input) noexcept -> bool {
            if(input.ip || (max_candidates_!=0 && endpoints.size()>max_candidates_))return false;
            for(auto const& endpoint : endpoints) {
                auto address=endpoint.address();
                if(!address.is_v4() && !address.is_v6())return false;
            }
            auto fill=[&](rules::ProgramAddress* dst) noexcept {
                for(std::size_t i=0;i<endpoints.size();++i) {
                    auto address=endpoints[i].address();
                    if(address.is_v4()) {
                        // A previous resolution can leave IPv6 bytes in the inline slot.
                        auto bytes=address.to_v4().to_bytes();
                        dst[i]={.size=4};
                        std::ranges::copy(bytes,dst[i].bytes.begin());
                    }
                    else {auto bytes=address.to_v6().to_bytes();dst[i].size=16;std::ranges::copy(bytes,dst[i].bytes.begin());}
                }
            };
            if(endpoints.size()<=kInlineCapacity) {
                fill(inline_.data());
                addresses_.reset();
            } else {
                std::unique_ptr<rules::ProgramAddress[]> next(new (std::nothrow) rules::ProgramAddress[endpoints.size()]);
                if(!next)return false;
                fill(next.get());
                addresses_=std::move(next);
            }
            size_=endpoints.size();resolved_=true;input.candidates=view();return true;
        }
        // A program can match either the original literal or resolved IPs,
        // never both. Publish a new candidate view only on success.
        [[nodiscard]] auto replace_literal(std::span<corosio::endpoint const> endpoints,
                                            rules::ProgramInput& input) noexcept -> bool {
            auto literal = std::exchange(input.ip, std::nullopt);
            if (assign(endpoints, input)) return true;
            input.ip = literal;
            return false;
        }
        [[nodiscard]] auto view() const noexcept -> std::optional<std::span<rules::ProgramAddress const>> {
            if(!resolved_)return {};
            auto const* ptr = size_<=kInlineCapacity ? inline_.data() : addresses_.get();
            return std::span<rules::ProgramAddress const>(ptr,size_);
        }
    };
    // The pre-read buffer is borrowed through replay. Feeding occurs once,
    // before the socket reader starts, so a parser that finishes early or
    // fills its budget cannot discard the remaining bytes.
    class TcpPrefetch {
        std::span<std::uint8_t const> tail_;
        bool fed_=false;
    public:
        TcpPrefetch()=default;
        TcpPrefetch(TcpPrefetch const&)=delete;
        auto operator=(TcpPrefetch const&) -> TcpPrefetch& = delete;
        [[nodiscard]] auto feed(TcpSniffer& sniffer,std::span<std::uint8_t const> bytes) noexcept -> bool {
            if(fed_)return false;
            fed_=true;
            auto result=sniffer.feed(bytes);
            tail_=bytes.subspan(result.consumed);
            return true;
        }
        [[nodiscard]] auto tail() const noexcept -> std::span<std::uint8_t const> {return tail_;}
    };
    // A numeric request keeps its original address in the request owner.
    // Resolving a sniffed name replaces input.ip with candidates for matching.
    // Only decide which target to dial after all override actions have run.
    struct TcpResolution {
        std::string_view original_ip;
        bool route_only = false;
        bool sniffed = false;

        [[nodiscard]] auto dial_address(std::optional<std::string_view> configured, bool override_sniffed) const noexcept
            -> std::optional<std::string_view> {
            if (configured || !route_only || override_sniffed || original_ip.empty()) return configured;
            return original_ip;
        }
    };
    enum class RouteResolveError { state,deadline,lookup,invalid_candidates };
    // Resolver returns expected<vector<endpoint>, E> and owns cancellation of
    // its in-flight lookup. Its deadline is the request's absolute deadline.
    // The caller retains endpoints for dialing and candidates for matching.
    template<class Resolver>
    auto resolve_tcp_action(rules::ProgramCursor& cursor,rules::ProgramStep step,rules::ProgramInput& input,
        RouteCandidates& candidates,std::vector<corosio::endpoint>& endpoints,Resolver& resolver,
        TcpResolution& resolution, std::chrono::steady_clock::time_point deadline) -> capy::task<std::expected<void,RouteResolveError>> {
        auto const& pending=cursor.pending();
        if(!pending || pending->rule_index!=step.rule_index || pending->next_index!=step.next_index ||
            pending->action.kind!=rules::ProgramActionKind::resolve || step.action.kind!=rules::ProgramActionKind::resolve ||
            pending->action!=step.action)co_return std::unexpected(RouteResolveError::state);
        if(std::chrono::steady_clock::now()>=deadline)co_return std::unexpected(RouteResolveError::deadline);
        auto domain=rules::RouteDestination::lookup_domain(input);
        if(!domain) {
            if(!cursor.complete(step))co_return std::unexpected(RouteResolveError::state);
            resolution.route_only=step.action.route_only;
            co_return std::expected<void,RouteResolveError>{};
        }
        if(!input.port || !*input.port || (input.ip && (input.fakeip_domain || input.explicit_domain)))
            co_return std::unexpected(RouteResolveError::state);
        auto result=co_await resolver(*domain,*input.port,deadline);
        if(!result)co_return std::unexpected(RouteResolveError::lookup);
        if(std::chrono::steady_clock::now()>=deadline)co_return std::unexpected(RouteResolveError::deadline);
        auto literal=input.ip;
        if(!candidates.replace_literal(*result,input)) {
            co_return std::unexpected(RouteResolveError::invalid_candidates);
        }
        if (literal) resolution.original_ip=*literal;
        resolution.sniffed=!input.fakeip_domain && !input.explicit_domain;
        resolution.route_only=step.action.route_only;
        endpoints=std::move(*result);
        if(!cursor.complete(step))co_return std::unexpected(RouteResolveError::state);
        co_return std::expected<void,RouteResolveError>{};
    }
    enum class RouteTcpStop { terminal,resolve,options,uncertain,exhausted,canceled,io_error,rule_error,state_error };
    enum class UnknownRoutePolicy { pause,skip };
    struct RouteTcpResult {
        RouteTcpStop stop;
        std::optional<rules::ProgramStep> step;
        std::optional<rules::Error> rule_error;
        std::error_code system{};
        std::optional<TcpReadResult> sniff;
        bool override_destination_with_sniff=false;
    };
    // Default server-first skip ports aligned with sing-box common/sniff/sniff.go
    // (SMTP 25/465/587, IMAP 143/993, POP3 110/995). Overridable via sniff-skip-ports.
    [[nodiscard]] inline constexpr auto is_server_first_port(std::uint16_t port) noexcept -> bool {
        return port==25 || port==110 || port==143 || port==465 || port==587 || port==993 || port==995;
    }

    // Program, cursor, socket, sniffer and all input views outlive this task.
    // The owner must replay sniffer.wire() and any unaccepted prefetched tail
    // exactly once after routing. Resolve remains an explicit pending action;
    // the owner supplies the result and acknowledges it before resuming.
    // Each sniff action selects its own protocols. Reuse the retained prefix
    // and the original absolute deadline if a wider selection needs more data.
    template<class Reader>
    auto run_tcp_route_with_reader(rules::RouteProgram const& program,rules::ProgramCursor& cursor,
        rules::ProgramInput& input,TcpSniffer& sniffer,Reader& reader,
        std::chrono::steady_clock::time_point sniff_deadline,bool wait_unknown=true,
        UnknownRoutePolicy unknown_policy=UnknownRoutePolicy::pause,
        std::optional<std::span<std::uint16_t const>> skip_ports=std::nullopt)
        -> capy::task<RouteTcpResult> {
        std::optional<TcpReadResult> last_sniff;
        bool override_destination=false;
        auto should_skip_port=[&](std::uint16_t port) noexcept -> bool {
            if (skip_ports) return std::ranges::contains(*skip_ports, port);
            return is_server_first_port(port);
        };
        auto finish=[&](RouteTcpStop stop,std::optional<rules::ProgramStep> step={},
            std::optional<rules::Error> rule_error={},std::error_code system={}) -> RouteTcpResult {
            return {stop,std::move(step),std::move(rule_error),system,last_sniff,
                override_destination && input.sniffed_domain.has_value()};
        };
        for (;;) {
            auto result=cursor.poll(program,input,wait_unknown);
            if(!result)co_return finish(RouteTcpStop::rule_error,{},std::move(result.error()));
            if(result->kind==rules::ProgramPreflightKind::uncertain) {
                if(unknown_policy==UnknownRoutePolicy::pause)co_return finish(RouteTcpStop::uncertain);
                if(!cursor.skip_unknown(result->rule_index))co_return finish(RouteTcpStop::state_error);
                continue;
            }
            if(result->kind==rules::ProgramPreflightKind::exhausted)co_return finish(RouteTcpStop::exhausted);
            auto step=*result->step;
            if(step.terminal())co_return finish(RouteTcpStop::terminal,step);
            if(step.action.kind==rules::ProgramActionKind::resolve)co_return finish(RouteTcpStop::resolve,step);
            if(step.action.kind==rules::ProgramActionKind::route_options)co_return finish(RouteTcpStop::options,step);
            if(step.action.kind!=rules::ProgramActionKind::sniff)co_return finish(RouteTcpStop::state_error,step);
            if(step.action.sniff_protocols==0 && input.port && should_skip_port(*input.port)) {
                if(!cursor.complete(step))co_return finish(RouteTcpStop::state_error,step);
                continue;
            }
            if(step.action.sniff_protocols!=0) {
                std::uint32_t mask=0;
                auto allow=[&](rules::Protocol rp,TcpProtocol tp) {
                    if(step.action.sniff_protocols & rules::protocol_mask(rp)) mask|=TcpSniffer::protocol_bit(tp);
                };
                allow(rules::Protocol::http,TcpProtocol::http);
                allow(rules::Protocol::tls,TcpProtocol::tls);
                allow(rules::Protocol::ssh,TcpProtocol::ssh);
                allow(rules::Protocol::bittorrent,TcpProtocol::bittorrent);
                allow(rules::Protocol::rdp,TcpProtocol::rdp);
                allow(rules::Protocol::dns,TcpProtocol::dns);
                if(mask==0) {
                    if(!cursor.complete(step))co_return finish(RouteTcpStop::state_error,step);
                    continue;
                }
                sniffer.set_allowed_protocols(mask);
            } else {
                sniffer.set_allowed_protocols();
            }
            if(step.action.sniff_override_destination) override_destination=true;
            if (auto state=sniffer.limit(); state.status!=TcpStatus::need_more) {
                last_sniff=TcpReadResult{TcpReadStop::classified,state,{}};
            } else {
                auto effective_deadline=sniff_deadline;
                if(step.action.sniff_timeout_ms>0)
                    effective_deadline=std::min(sniff_deadline,
                        std::chrono::steady_clock::now()+std::chrono::milliseconds(step.action.sniff_timeout_ms));
                last_sniff=co_await reader(sniffer,effective_deadline);
            }
            if(last_sniff->stop==TcpReadStop::canceled)co_return finish(RouteTcpStop::canceled,step,{},last_sniff->error);
            if(last_sniff->stop==TcpReadStop::io_error)co_return finish(RouteTcpStop::io_error,step,{},last_sniff->error);
            input.sniffed_domain=last_sniff->sniff.status==TcpStatus::matched
                ? last_sniff->sniff.domain : std::nullopt;
            input.client=last_sniff->sniff.status==TcpStatus::matched ? last_sniff->sniff.client : std::nullopt;
            input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)]=
                last_sniff->sniff.status==TcpStatus::matched && last_sniff->sniff.name_kind==TcpNameKind::numeric;
            input.tls_ech.reset();
            switch(last_sniff->sniff.protocol) {
            case TcpProtocol::http: input.protocol=rules::Protocol::http;break;
            case TcpProtocol::tls:
                input.protocol=rules::Protocol::tls;
                input.tls_ech=last_sniff->sniff.name_kind==TcpNameKind::tls_outer_ech;
                break;
            case TcpProtocol::ssh:
                input.protocol=rules::Protocol::ssh;
                input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)]=true;
                break;
            case TcpProtocol::bittorrent:
                input.protocol=rules::Protocol::bittorrent;
                input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)]=true;
                break;
            case TcpProtocol::rdp:
                input.protocol=rules::Protocol::rdp;
                input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)]=true;
                break;
            case TcpProtocol::dns:
                input.protocol=rules::Protocol::dns;
                if(!input.sniffed_domain) input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)]=true;
                break;
            case TcpProtocol::unknown: input.protocol.reset();break;
            }
            if(!cursor.complete(step))co_return finish(RouteTcpStop::state_error,step);
        }
    }

    template<class Socket>
    auto run_tcp_route(rules::RouteProgram const& program,rules::ProgramCursor& cursor,rules::ProgramInput& input,
        Socket& socket,TcpSniffer& sniffer,std::chrono::steady_clock::time_point deadline,bool wait_unknown=true,
        UnknownRoutePolicy unknown_policy=UnknownRoutePolicy::pause,
        std::optional<std::span<std::uint16_t const>> skip_ports=std::nullopt) -> capy::task<RouteTcpResult> {
        auto reader=[&](TcpSniffer& target,auto limit) {return read_tcp_sniff(socket,target,limit);};
        co_return co_await run_tcp_route_with_reader(program,cursor,input,sniffer,reader,deadline,wait_unknown,unknown_policy,skip_ports);
    }

    enum class ReplayStatus { ready,active,complete,failed };
    // Borrowed segments are in receive order: bytes accepted by the sniffer,
    // then any pre-existing suffix that could not enter its bounded buffer.
    // A failed, canceled or abandoned write poisons the cursor so callers
    // cannot accidentally replay a partially transmitted prefix a second time.
    class TcpReplay {
        std::array<std::span<std::uint8_t const>,2> segments_;
        ReplayStatus status_=ReplayStatus::ready;
        std::size_t segment_=0,offset_=0;
    public:
        TcpReplay(std::span<std::uint8_t const> retained,std::span<std::uint8_t const> tail={}) noexcept
            :segments_{retained,tail} {}
        TcpReplay(TcpReplay const&)=delete;
        auto operator=(TcpReplay const&) -> TcpReplay& = delete;
        [[nodiscard]] auto status() const noexcept -> ReplayStatus {return status_;}
        [[nodiscard]] auto committed() const noexcept -> std::size_t {
            return segment_==0 ? offset_ : segment_==1 ? segments_[0].size()+offset_ : segments_[0].size()+segments_[1].size();
        }
        // The writer consumes an entire segment or reports failure. It may
        // have committed a prefix on failure, so failure poisons this replay.
        template<class Writer>
        auto send_all(Writer& writer,std::chrono::steady_clock::time_point deadline) -> capy::task<bool> {
            if(status_!=ReplayStatus::ready)co_return false;
            status_=ReplayStatus::active;
            struct Guard {TcpReplay& replay;~Guard(){if(replay.status_==ReplayStatus::active)replay.status_=ReplayStatus::failed;}} guard{*this};
            while(segment_<segments_.size()) {
                auto pending=segments_[segment_].subspan(offset_);
                if(pending.empty()){++segment_;offset_=0;continue;}
                if(std::chrono::steady_clock::now()>=deadline)co_return false;
                auto [error]=co_await corosio::timeout(writer(pending),deadline);
                if(error)co_return false;
                offset_+=pending.size();
            }
            status_=ReplayStatus::complete;co_return true;
        }
        template<class Socket>
        auto send(Socket& socket,std::chrono::steady_clock::time_point deadline) -> capy::task<bool> {
            if(status_!=ReplayStatus::ready)co_return false;
            status_=ReplayStatus::active;
            struct Guard {TcpReplay& replay;~Guard(){if(replay.status_==ReplayStatus::active)replay.status_=ReplayStatus::failed;}} guard{*this};
            while(segment_<segments_.size()) {
                auto pending=segments_[segment_].subspan(offset_);
                if(pending.empty()){++segment_;offset_=0;continue;}
                if(std::chrono::steady_clock::now()>=deadline)co_return false;
                auto operation=socket.write_some(capy::const_buffer(pending.data(),pending.size()));
                auto [error,size]=co_await corosio::timeout(std::move(operation),deadline);
                if(size>pending.size())co_return false;
                offset_+=size;
                if(error || !size)co_return false;
            }
            status_=ReplayStatus::complete;co_return true;
        }
    };
}
