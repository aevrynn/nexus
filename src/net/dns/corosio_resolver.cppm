export module dns.corosio_resolver;
import std;
import functional;
export import dns.corosio_query;
import platform.linux_random;

export namespace dns::detail {
    enum class ResolveError {
        state, random, transport, timeout, canceled, protocol, alias_loop, limit,
        name_not_found, no_data, referral, indeterminate, server_failure, refused, policy_rejected, invalid_request, policy_dropped,
        budget_exhausted
    };
    // Task owners retain exceptions separately from ordinary DNS failures.
    // Preserve allocation exhaustion when translating those exceptions.
    inline auto resolve_task_exception(std::exception_ptr const& exception) noexcept -> ResolveError {
        if(!exception)return ResolveError::state;
        try {std::rethrow_exception(exception);}
        catch(std::bad_alloc const&) {return ResolveError::limit;}
        catch(...) {return ResolveError::state;}
    }
    // The platform boundary preserves Linux getrandom's nonblocking, fail-closed semantics.
    inline auto random_id() -> std::expected<std::uint16_t, ResolveError> {
        std::array<std::uint8_t,2> bytes{};
        if (!platform::secure_random(std::as_writable_bytes(std::span(bytes))))
            return std::unexpected(ResolveError::random);
        return static_cast<std::uint16_t>((std::uint16_t(bytes[0])<<8)|bytes[1]);
    }
    // Called only for NOERROR without addresses. A CNAME without an SOA
    // continues resolution. An empty answer without an alias cannot do so.
    inline auto empty_address_result(Response const& response, AddressAnswer const& answer,
        std::optional<std::uint32_t>& soa) -> std::optional<ResolveError> {
        soa=negative_ttl(response,answer.canonical_name);
        if (soa) return valid_negative_answer(response,answer) ? ResolveError::no_data : ResolveError::protocol;
        if (answer.chain.size()!=1) return {};
        auto const& name=answer.canonical_name;
        for (auto const& record:response.records) {
            if (record.section!=Section::authority || record.klass!=1 || record.type!=2) continue;
            auto const& zone=record.name;
            if (zone=="." || name==zone ||
                (name.size()>zone.size() && name.ends_with(zone) && name[name.size()-zone.size()-1]=='.'))
                return ResolveError::referral;
        }
        return ResolveError::indeterminate;
    }
    class AddressResolver {
        dns_io::io_context& context_;
        std::unique_ptr<FallbackQuery> active_;
        ProtectedQuery const* protection_;
        bool started_=false, canceled_=false, tcp_only_=false, edns_=false;
        std::optional<ClientSubnet> subnet_;
        std::optional<std::uint32_t> negative_ttl_;
    public:
        explicit AddressResolver(dns_io::io_context& context, bool tcp_only=false, bool edns=false,std::optional<ClientSubnet> subnet={},
            ProtectedQuery const* protection=nullptr)
            : context_(context),protection_(protection),tcp_only_(tcp_only), edns_(edns || subnet.has_value()),subnet_(subnet) {}
        auto negative_cache_ttl() const noexcept -> std::optional<std::uint32_t> { return negative_ttl_; }
        auto cancel() noexcept -> void { canceled_=true; if (active_) active_->cancel(); }
        auto resolve_random(dns_io::endpoint upstream, Question question,
                            std::chrono::steady_clock::time_point deadline)
            -> dns_capy::task<std::expected<AddressAnswer,ResolveError>> {
            auto generator=[] { return random_id(); };
            co_return co_await resolve(upstream,std::move(question),deadline,generator);
        }
        // The generator is borrowed for the whole coroutine. Owner and generator
        // must outlive completion, including after cancellation.
        auto resolve(dns_io::endpoint upstream, Question question,
                     std::chrono::steady_clock::time_point deadline,
                     functional::function_ref<std::expected<std::uint16_t,ResolveError>()> next_id,
                     std::optional<Response>* first=nullptr)
            -> dns_capy::task<std::expected<AddressAnswer,ResolveError>> {
            using Clock=std::chrono::steady_clock;
            if (started_) co_return std::unexpected(ResolveError::state);
            started_=true;
            auto start=Clock::now();
            std::vector<std::string> visited;
            std::optional<std::uint32_t> ttl;
            bool edns_active=edns_;
            for (;;) {
                if (canceled_) co_return std::unexpected(ResolveError::canceled);
                if (Clock::now()>=deadline) co_return std::unexpected(ResolveError::timeout);
                std::expected<Response,UdpError> response=std::unexpected(UdpError::state);
                if (first && *first) {
                    auto& wire=(**first).wire;
                    if (wire.size()<2) co_return std::unexpected(ResolveError::protocol);
                    auto const wire_id=static_cast<std::uint16_t>((std::uint16_t(wire[0])<<8)|wire[1]);
                    // A selected response can have been rewritten since parsing.
                    auto verified=parse_owned_response(std::move(wire),wire_id,question);
                    first->reset();
                    first=nullptr;
                    if (!verified) co_return std::unexpected(ResolveError::protocol);
                    // ResponseQuery may have legitimately retried an
                    // EDNS FORMERR without EDNS before handing it off.
                    if (edns_active && !verified->edns && !subnet_) edns_active=false;
                    response=std::move(*verified);
                } else {
                    auto id=next_id();
                    if (!id) co_return std::unexpected(id.error());
                    QueryMessage query{*id,0x0100,question,edns_active ? std::optional<QueryEdns>{QueryEdns{1232,0,false,{}}} : std::nullopt};
                    if(subnet_ && !set_query_client_subnet(query,subnet_))co_return std::unexpected(ResolveError::protocol);
                    active_=std::make_unique<FallbackQuery>(context_,tcp_only_,nullptr,protection_);
                    response=co_await active_->query_borrowed(upstream,query,deadline);
                    active_.reset();
                    // UDP and TCP parsed this exact question and ID. A custom
                    // transport may hand us mutable or inconsistent metadata.
                    if (protection_ && response && !canceled_ && (response->rcode==0 || response->rcode==3)) {
                        if (!address_response_options(*response,edns_active,subnet_))
                            co_return std::unexpected(ResolveError::protocol);
                        auto verified=parse_owned_response(std::move(response->wire),*id,question);
                        if (!verified) co_return std::unexpected(verified.error()==MessageError::limit ?
                            ResolveError::limit : ResolveError::protocol);
                        if (verified->rcode!=response->rcode) co_return std::unexpected(ResolveError::protocol);
                        response=std::move(*verified);
                    }
                }
                if (canceled_) co_return std::unexpected(ResolveError::canceled);
                if (!response) {
                    auto error=response.error();
                    co_return std::unexpected(error==UdpError::budget_exhausted ? ResolveError::budget_exhausted : error==UdpError::timeout ? ResolveError::timeout :
                        error==UdpError::canceled ? ResolveError::canceled :
                        error==UdpError::transport ? ResolveError::transport : ResolveError::protocol);
                }
                // Only a plain FORMERR without OPT indicates an unextended server.
                if (edns_active && response->rcode==1 && !response->edns) {
                    if(subnet_)co_return std::unexpected(ResolveError::protocol);
                    edns_active=false;
                    continue;
                }
                if (!address_response_options(*response,edns_active,subnet_))
                    co_return std::unexpected(ResolveError::protocol);
                auto save_negative_ttl = [&](std::optional<std::uint32_t> value) {
                    if (value) {
                        if (ttl) *value=std::min(*value,*ttl);
                        auto elapsed=std::chrono::ceil<std::chrono::seconds>(Clock::now()-start).count();
                        negative_ttl_=elapsed>=*value ? 0 : *value-static_cast<std::uint32_t>(elapsed);
                    }
                };
                if (response->rcode!=0 && response->rcode!=3)
                    co_return std::unexpected(response->rcode==2 ? ResolveError::server_failure :
                        response->rcode==5 ? ResolveError::refused : ResolveError::protocol);
                auto answer=address_chain(*response,question);
                if (!answer) co_return std::unexpected(answer.error()==MessageError::alias_loop ? ResolveError::alias_loop :
                                                       answer.error()==MessageError::limit ? ResolveError::limit : ResolveError::protocol);
                // address_chain already enforces both limits within one
                // response. Check only for overlaps with earlier responses.
                if (!visited.empty()) {
                    auto count=visited.size();
                    for (auto const& name:answer->chain) {
                        if (std::ranges::contains(visited,name)) co_return std::unexpected(ResolveError::alias_loop);
                        if (count++==16) co_return std::unexpected(ResolveError::limit);
                    }
                }
                if (answer->ttl) ttl=ttl ? std::min(*ttl,*answer->ttl) : answer->ttl;
                if (response->rcode==3) {
                    save_negative_ttl(negative_ttl(*response,answer->canonical_name));
                    co_return std::unexpected(ResolveError::name_not_found);
                }
                if (answer->addresses.empty()) {
                    std::optional<std::uint32_t> soa;
                    if (auto error=empty_address_result(*response,*answer,soa)) {
                        if (*error==ResolveError::no_data) save_negative_ttl(soa);
                        co_return std::unexpected(*error);
                    }
                }
                if (!visited.empty()) {
                    visited.insert(visited.end(),std::make_move_iterator(answer->chain.begin()),
                        std::make_move_iterator(answer->chain.end()));
                    answer->chain=std::move(visited);
                }
                if (!answer->addresses.empty()) {
                    if (ttl) {
                        auto elapsed=std::chrono::ceil<std::chrono::seconds>(Clock::now()-start).count();
                        answer->ttl=elapsed>=*ttl ? 0 : *ttl-static_cast<std::uint32_t>(elapsed);
                    }
                    co_return std::move(*answer);
                }
                // The next response begins with the previous terminal name.
                question.name=std::move(answer->canonical_name);
                visited=std::move(answer->chain);
                visited.pop_back();
            }
        }
    };
}
