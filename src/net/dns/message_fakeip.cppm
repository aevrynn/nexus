export module dns.message_fakeip;
import std;
import dns.fakeip_shared;
import dns.fakeip_registry;
import dns.fakeip_response;
import dns.message;
import dns.message_synthetic;
import dns.policy;
import dns.ptr_address;
import rules;
import dns.corosio_resolver;

export namespace dns {
    struct FakeIpPublisher {
        FakeIpShared& registry;
        std::uint32_t first, ttl;
        std::uint64_t view;
        bool ipv6;

        [[nodiscard]] auto suppresses_ipv6(QueryMessage const& query) const noexcept -> bool {
            return !ipv6 && query.question.klass == 1 && query.question.type == 28;
        }

        [[nodiscard]] auto suppresses_nodata(QueryMessage const& query) const noexcept -> bool {
            return suppresses_ipv6(query) || (query.question.klass == 1 && (query.question.type == 64 || query.question.type == 65));
        }

        [[nodiscard]] auto query_wire(QueryMessage const& query) const
            -> std::optional<Bytes> {
            auto use_ipv6=query.question.type==28;
            if (query.question.klass!=1 || (query.question.type!=1 && !(use_ipv6 && ipv6)))
                return std::nullopt;
            auto wire = encode_query(query);
            if (!wire || !validate_fakeip_query(*wire,use_ipv6)) return std::nullopt;
            return std::move(*wire);
        }
    };

    // Exists only for the client exchange, and finishes after its transport
    // completes. Ambiguous sends extend the lease just like successful ones.
    class FakeIpPublication {
        std::unique_ptr<FakeIpShared::Response> response_;
        bool possibly_sent_ = false;
    public:
        FakeIpPublication() = default;
        FakeIpPublication(FakeIpPublication const&) = delete;
        auto operator=(FakeIpPublication const&) -> FakeIpPublication& = delete;
        ~FakeIpPublication() { finish(); }
        auto finish() noexcept -> void {
            if (response_) {
                try { (void)response_->finish(possibly_sent_); }
                catch (...) {} // The retained pin prevents address reuse.
                response_.reset();
            }
        }
        auto begin_send() noexcept -> void { possibly_sent_ = true; }
        [[nodiscard]] auto respond(FakeIpPublisher const& publisher, QueryMessage const& query,
            Bytes const& query_wire,std::optional<std::uint32_t> ttl,std::optional<std::uint64_t> policy_view={})
            -> std::expected<Bytes, detail::ResolveError> {
            using Error = detail::ResolveError;
            if (response_) return std::unexpected(Error::state);
            auto response = publisher.registry.respond(publisher.first,query_wire,policy_view.value_or(publisher.view),query.question.type==28);
            if (!response) return std::unexpected(Error::transport);
            response_ = std::move(*response);
            auto answer = response_->wire();
            if (!ttl || *ttl >= publisher.ttl) return Bytes(answer.begin(), answer.end());
            auto parsed = parse_response(answer, query.id, query.question);
            if (!parsed) return std::unexpected(Error::protocol);
            auto encoded = encode_response(*parsed, query.id, ttl);
            if (!encoded) return std::unexpected(Error::protocol);
            return std::move(*encoded);
        }
    };

    [[nodiscard]] inline auto fakeip_ptr_response(FakeIpShared const& registry,
        QueryMessage const& query, std::uint64_t view)
        -> std::optional<std::expected<Bytes, detail::ResolveError>> {
        using Error = detail::ResolveError;
        using Result = std::expected<Bytes, Error>;
        if (query.question.klass != 1 || query.question.type != 12) return std::nullopt;
        auto parsed = parse_ptr_address(query.question.name);
        if (!parsed) return std::nullopt;
        auto looked = registry.lookup_ptr(std::span(parsed->bytes).first(parsed->size), view);
        if (!looked) return Result(std::unexpected(Error::transport));
        if (looked->status == FakeIpPtrStatus::not_fakeip) return std::nullopt;
        policy::PredefinedResponse reply;
        if (looked->status == FakeIpPtrStatus::unmapped) {
            reply.rcode = 3;
        } else {
            auto encoded_name = make_query(0, {looked->domain, 1});
            if (!encoded_name || encoded_name->size() < 16)
                return Result(std::unexpected(Error::protocol));
            Bytes rdata(encoded_name->begin() + 12, encoded_name->end() - 4);
            reply.rcode = 0;
            reply.records.push_back(policy::PredefinedRecord{
                .section = policy::ResponseSection::answer,
                .name = "@",
                .type = 12,
                .klass = 1,
                .ttl = looked->ttl,
                .data = std::move(rdata),
            });
        }
        auto wire = synthetic_message(query, reply);
        if (!wire) return Result(std::unexpected(Error::protocol));
        return Result(std::move(*wire));
    }

    [[nodiscard]] inline auto fakeip_ptr_response(FakeIpPublisher const& publisher,
        QueryMessage const& query, std::optional<std::uint64_t> policy_view = {})
        -> std::optional<std::expected<Bytes, detail::ResolveError>> {
        return fakeip_ptr_response(publisher.registry, query, policy_view.value_or(publisher.view));
    }
}
