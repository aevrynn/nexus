export module dns.local_response;
import std;
import dns.response_query;
import dns.local_config;
import dns.corosio_resolver;
import capy;
import corosio;

export namespace dns::detail {
    struct LocalResponseSelection { Response response;dns_io::endpoint upstream;bool tcp;std::string question;bool local=true;std::shared_ptr<ProtectedQuery const> protection{}; };
    // Origin and budget stay with the response selected by a later respond.
    struct EvaluatedResponseMeta {
        dns_io::endpoint upstream;bool tcp;std::string question;bool local,empty;
        std::chrono::steady_clock::time_point deadline;
        std::optional<ClientSubnet> subnet;
        std::shared_ptr<ProtectedQuery const> protection{};
    };
    auto prepare_local_search(LocalSnapshot const& snapshot, std::string_view name, std::uint16_t type,
        std::optional<std::string_view> fixed_candidate, std::vector<std::string>& candidates)
        -> std::expected<std::optional<LocalResponseSelection>,ResolveError> {
        std::optional<std::string> normalized;
        if (type==1 || type==28) {
            auto hosts=local_hosts_response(snapshot,name,type);
            if (!hosts) return std::unexpected(hosts.error());
            if (hosts->response)
                return LocalResponseSelection{std::move(*hosts->response),{},false,std::move(hosts->question)};
            normalized=std::move(hosts->question);
        } else normalized=normalize_local_name(name);
        if (!type || !normalized) return std::unexpected(ResolveError::protocol);
        auto search=local_response_candidates(snapshot.config,name,*normalized);
        if (!search) return std::unexpected(search.error());
        if (fixed_candidate) {
            auto canonical=normalize_local_name(*fixed_candidate);
            if (!canonical || !std::ranges::contains(*search,*canonical)) return std::unexpected(ResolveError::protocol);
            search->clear();
            search->push_back(std::move(*canonical));
        }
        candidates=std::move(*search);
        return std::nullopt;
    }

    // A negative response advances to the next search candidate. Transport
    // errors and server failures instead advance to another server.
    auto local_response_negative(Response& response, std::string const& candidate, std::uint16_t type,
        std::optional<ClientSubnet> const& subnet) -> std::expected<bool,ResolveError> {
        if (response.rcode==2) return std::unexpected(ResolveError::server_failure);
        if (response.rcode==5) return std::unexpected(ResolveError::refused);
        if (response.rcode!=0 && response.rcode!=3) return std::unexpected(ResolveError::protocol);
        if (type!=1 && type!=28) return response.rcode==3;
        // The adapter can return a rewritten cache entry. Validate its wire
        // against the candidate before trusting its records or the SOA.
        if (response.wire.size()<2) return std::unexpected(ResolveError::protocol);
        auto id=static_cast<std::uint16_t>((std::uint16_t(response.wire[0])<<8)|response.wire[1]);
        Question question{candidate,type};
        auto parsed=parse_owned_response(std::move(response.wire),id,question);
        if (!parsed || parsed->rcode!=response.rcode || !address_response_options(*parsed,subnet.has_value(),subnet))
            return std::unexpected(ResolveError::protocol);
        response=std::move(*parsed);
        auto answer=address_chain(response,question);
        if (!answer) return std::unexpected(ResolveError::protocol);
        if (response.rcode==3) return true;
        if (answer->addresses.empty()) {
            std::optional<std::uint32_t> soa;
            if (auto error=empty_address_result(response,*answer,soa)) {
                if (*error==ResolveError::no_data) return true;
                return std::unexpected(*error);
            }
        }
        return false;
    }
    // Adapter owns cancellation and returns a complete response from its
    // generation-scoped view. The same algorithm serves stream and datagram
    // callers without introducing an additional forwarding coroutine.
    template<class Lookup>
    class BasicLocalResponseResolver {
        using Clock=std::chrono::steady_clock;
        Lookup& lookup_;
        std::shared_ptr<LocalSnapshot const> snapshot_;
        std::size_t rotation_;
        std::optional<ClientSubnet> subnet_;
        bool canceled_=false,started_=false;
        std::size_t* next_rotation_=nullptr;
    public:
        BasicLocalResponseResolver(Lookup& lookup,std::shared_ptr<LocalSnapshot const> snapshot,std::size_t rotation,std::size_t* next_rotation=nullptr,std::optional<ClientSubnet> subnet={})
            : lookup_(lookup),snapshot_(std::move(snapshot)),rotation_(rotation),subnet_(subnet),next_rotation_(next_rotation) {}
        auto cancel() noexcept -> void { canceled_=true;lookup_.cancel(); }
        auto resolve(std::string const& name,std::uint16_t type,Clock::time_point deadline,bool disabled,
                     std::optional<std::string_view> fixed_candidate={})
            -> dns_capy::task<std::expected<LocalResponseSelection,ResolveError>> {
            if (started_) co_return std::unexpected(ResolveError::state);started_=true;
            if (canceled_) co_return std::unexpected(ResolveError::canceled);
            if (!snapshot_) co_return std::unexpected(ResolveError::state);
            std::vector<std::string> candidates;
            {
                auto hosts=prepare_local_search(*snapshot_,name,type,fixed_candidate,candidates);
                if (!hosts) co_return std::unexpected(hosts.error());
                if (*hosts) co_return std::move(**hosts);
            }
            auto const& config=snapshot_->config;
            auto rotation=config.rotate ? rotation_%config.servers.size() : 0;
            if (config.rotate && next_rotation_) *next_rotation_=rotation_;
            std::optional<LocalResponseSelection> last_negative;auto last=ResolveError::transport;
            for (auto& candidate:candidates) {
                bool negative=false;
                for (std::uint32_t attempt=0;attempt<config.attempts;++attempt) {
                    for (std::size_t index=0;index<config.servers.size();++index) {
                        if (canceled_) co_return std::unexpected(ResolveError::canceled);
                        auto now=Clock::now();if (now>=deadline) co_return std::unexpected(ResolveError::timeout);
                        auto const& server=config.servers[(rotation+index)%config.servers.size()];
                        dns_io::endpoint upstream;
                        if (server.ipv6) upstream={dns_io::ipv6_address(server.address),server.port};
                        else { dns_io::ipv4_address::bytes_type bytes{};std::copy_n(server.address.begin(),4,bytes.begin());upstream={dns_io::ipv4_address(bytes),server.port}; }
                        auto response=co_await lookup_.resolve(snapshot_,upstream,candidate,type,std::min(deadline,now+std::chrono::seconds(config.timeout_seconds)),config.use_tcp,disabled);
                        if (canceled_) co_return std::unexpected(ResolveError::canceled);
                        if (!response) { last=response.error();if (last==ResolveError::transport || last==ResolveError::timeout) continue;co_return std::unexpected(last); }
                        auto result=local_response_negative(*response,candidate,type,subnet_);
                        if (!result) {
                            last=result.error();
                            if (last==ResolveError::server_failure || last==ResolveError::refused) continue;
                            co_return std::unexpected(last);
                        }
                        LocalResponseSelection selected{std::move(*response),upstream,config.use_tcp,std::move(candidate)};
                        if (!*result) co_return std::move(selected);
                        last_negative=std::move(selected);
                        negative=true;
                        break;
                    }
                    if (negative) break;
                }
                if (!negative) co_return std::unexpected(last);
            }
            if (last_negative) co_return std::move(*last_negative);
            co_return std::unexpected(last);
        }
    };
}
