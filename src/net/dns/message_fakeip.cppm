export module dns.message_fakeip;
import std;
import dns.fakeip_shared;
import dns.fakeip_registry;
import dns.fakeip_response;
import dns.message;
import dns.message_synthetic;
import dns.policy;
import dns.corosio_resolver;

export namespace dns {
    struct FakeIpPtrAddress {
        std::array<std::uint8_t, 16> bytes{};
        std::uint8_t size = 0;
        [[nodiscard]] auto view() const noexcept -> std::span<std::uint8_t const> {
            return std::span<std::uint8_t const>(bytes.data(), size);
        }
    };

    [[nodiscard]] inline auto parse_fakeip_ptr_address(std::string_view qname) noexcept
        -> std::optional<FakeIpPtrAddress> {
        if (qname.ends_with('.')) qname.remove_suffix(1);
        auto ieq_suffix = [](std::string_view s, std::string_view suffix) noexcept {
            if (s.size() <= suffix.size()) return false;
            auto tail = s.substr(s.size() - suffix.size());
            for (std::size_t i = 0; i < suffix.size(); ++i) {
                auto c = static_cast<unsigned char>(tail[i]);
                if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
                if (c != static_cast<unsigned char>(suffix[i])) return false;
            }
            return true;
        };
        if (ieq_suffix(qname, ".in-addr.arpa")) {
            auto labels = qname.substr(0, qname.size() - 13);
            std::array<std::uint8_t, 4> octets{};
            std::size_t pos = 0;
            for (int idx = 3; idx >= 0; --idx) {
                if (pos >= labels.size()) return std::nullopt;
                auto dot = labels.find('.', pos);
                auto part = dot == std::string_view::npos ? labels.substr(pos) : labels.substr(pos, dot - pos);
                if (part.empty() || part.size() > 3 || (part.size() > 1 && part[0] == '0'))
                    return std::nullopt;
                unsigned value = 0;
                for (char ch : part) {
                    if (ch < '0' || ch > '9') return std::nullopt;
                    value = value * 10u + static_cast<unsigned>(ch - '0');
                }
                if (value > 255u) return std::nullopt;
                octets[static_cast<std::size_t>(idx)] = static_cast<std::uint8_t>(value);
                if (idx == 0) {
                    if (dot != std::string_view::npos) return std::nullopt;
                } else {
                    if (dot == std::string_view::npos) return std::nullopt;
                    pos = dot + 1;
                }
            }
            FakeIpPtrAddress out{};
            out.size = 4;
            std::ranges::copy(octets, out.bytes.begin());
            return out;
        }
        if (ieq_suffix(qname, ".ip6.arpa")) {
            auto labels = qname.substr(0, qname.size() - 9);
            if (labels.size() != 63) return std::nullopt;
            FakeIpPtrAddress out{};
            out.size = 16;
            for (std::size_t i = 0; i < 32; ++i) {
                if (i > 0 && labels[i * 2 - 1] != '.') return std::nullopt;
                char ch = labels[i * 2];
                std::uint8_t nibble = 0;
                if (ch >= '0' && ch <= '9') nibble = static_cast<std::uint8_t>(ch - '0');
                else if (ch >= 'a' && ch <= 'f') nibble = static_cast<std::uint8_t>(10 + (ch - 'a'));
                else if (ch >= 'A' && ch <= 'F') nibble = static_cast<std::uint8_t>(10 + (ch - 'A'));
                else return std::nullopt;
                std::size_t byte_idx = 15u - (i / 2u);
                if ((i & 1u) == 0u) out.bytes[byte_idx] |= nibble;
                else out.bytes[byte_idx] |= static_cast<std::uint8_t>(nibble << 4u);
            }
            return out;
        }
        return std::nullopt;
    }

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
        auto parsed = parse_fakeip_ptr_address(query.question.name);
        if (!parsed) return std::nullopt;
        auto looked = registry.lookup_ptr(parsed->view(), view);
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
