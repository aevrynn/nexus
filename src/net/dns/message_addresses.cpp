module dns.message;
import std;
import dns.message_wire;

namespace dns {
    using namespace message_wire;
    auto negative_ttl(Response const& response, std::string_view name) -> std::optional<std::uint32_t> {
        std::string canonical(name);
        if (!canonicalize_name(canonical)) return {};
        std::optional<std::uint32_t> ttl;
        std::size_t closest=0;
        for (auto const& record : response.records) {
            if (record.section!=Section::authority || record.type!=6 || record.klass!=1) continue;
            auto const& zone=record.name;
            if (zone!="." && canonical!=zone &&
                !(canonical.size()>zone.size() && canonical.ends_with(zone) && canonical[canonical.size()-zone.size()-1]=='.')) continue;
            if (record.data_offset>response.wire.size() || record.data_length<20 ||
                record.data_length>response.wire.size()-record.data_offset) continue;
            auto specificity=zone=="." ? 0 : zone.size();
            auto value=std::min(record.ttl,get32(response.wire,record.data_offset+record.data_length-4));
            if (!ttl || specificity>closest) { ttl=value; closest=specificity; }
            else if (specificity==closest) ttl=std::min(*ttl,value);
        }
        return ttl;
    }
    auto detail::address_response_options(Response const& response, bool accept_edns,
        std::optional<ClientSubnet> const& subnet) -> std::expected<void, MessageError> {
        if (response.edns && (!accept_edns || response.edns->version ||
            (response.edns->flags & ~0x8000u) || !edns_options_allowed(response, subnet.has_value())))
            return std::unexpected(MessageError::unsupported);
        if (subnet && (!valid_client_subnet(*subnet) || !validate_response_ecs(ResponseEcsView{subnet}, response)))
            return std::unexpected(MessageError::mismatch);
        return {};
    }
    auto detail::valid_negative_answer(Response const& response, AddressAnswer const& answer) noexcept -> bool {
        for (auto const& record : response.records) {
            if (record.section != Section::answer) continue;
            if (record.klass != 1 || record.type != 5 || record.name == answer.canonical_name ||
                !std::ranges::contains(answer.chain, record.name)) return false;
        }
        return true;
    }
    auto detail::address_chain(Response const& response, Question const& expected)
        -> std::expected<AddressAnswer, MessageError> {
        if (expected.klass != 1 || (expected.type != 1 && expected.type != 28) ||
            (response.rcode != 0 && response.rcode != 3))
            return std::unexpected(MessageError::unsupported);
        AddressAnswer result{expected.name, {}, {}, {}};
        if (!canonicalize_name(result.canonical_name)) return std::unexpected(MessageError::invalid_name);
        auto add_ttl = [&](std::uint32_t ttl) {
            result.ttl = result.ttl ? std::min(*result.ttl, ttl) : ttl;
        };
        for (;;) {
            if (std::ranges::contains(result.chain, result.canonical_name))
                return std::unexpected(MessageError::alias_loop);
            if (result.chain.size() == 16) return std::unexpected(MessageError::limit);
            result.chain.push_back(result.canonical_name);
            std::string const* alias = nullptr;
            bool address_record = false;
            for (auto const& record : response.records) {
                if (record.section != Section::answer || record.klass != 1 || record.name != result.canonical_name)
                    continue;
                if (record.type == 1 || record.type == 28) address_record = true;
                if (record.type == 5) {
                    if (!record.cname || (alias && *alias != *record.cname))
                        return std::unexpected(MessageError::malformed);
                    alias = &*record.cname;
                    add_ttl(record.ttl);
                } else if (record.type == expected.type) {
                    auto size = expected.type == 1 ? 4u : 16u;
                    if (record.data_length != size || record.data_offset > response.wire.size() ||
                        size > response.wire.size() - record.data_offset) return std::unexpected(MessageError::malformed);
                    Address address{};
                    address.size = static_cast<std::uint8_t>(size);
                    std::copy_n(response.wire.begin() + record.data_offset, size, address.bytes.begin());
                    result.addresses.push_back(address);
                    add_ttl(record.ttl);
                }
            }
            if (!alias) {
                if (response.rcode == 3 && (!result.addresses.empty() || !valid_negative_answer(response, result)))
                    return std::unexpected(MessageError::malformed);
                return result;
            }
            if (address_record) return std::unexpected(MessageError::malformed);
            result.canonical_name = *alias;
        }
    }
    namespace {
    auto parse_address_chain(std::span<std::uint8_t const> data, std::uint16_t id, Question const& expected,
        bool accept_edns, bool negative, std::optional<ClientSubnet> subnet) -> std::expected<AddressAnswer, MessageError> {
        if (expected.klass != 1 || (expected.type != 1 && expected.type != 28))
            return std::unexpected(MessageError::unsupported);
        auto response = parse_response(data, id, expected);
        if (!response) return std::unexpected(response.error());
        if (response->rcode != (negative ? 3 : 0)) return std::unexpected(MessageError::unsupported);
        if (auto checked = detail::address_response_options(*response, accept_edns, subnet); !checked)
            return std::unexpected(checked.error());
        return detail::address_chain(*response, expected);
    }
    }
    auto parse_addresses(std::span<std::uint8_t const> data, std::uint16_t id, Question const& expected, bool accept_edns,std::optional<ClientSubnet> subnet)
        -> std::expected<AddressAnswer, MessageError> {
        return parse_address_chain(data,id,expected,accept_edns,false,subnet);
    }
    auto parse_nxdomain_alias(std::span<std::uint8_t const> data, std::uint16_t id, Question const& expected, bool accept_edns,std::optional<ClientSubnet> subnet)
        -> std::expected<AddressAnswer, MessageError> {
        return parse_address_chain(data,id,expected,accept_edns,true,subnet);
    }

}
