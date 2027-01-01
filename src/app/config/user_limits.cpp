// Per-user inbound connection, stream and bandwidth limit parser implementation.
module config;
import std;
import containers.flat_hash_map;
import glaze;
import config.kdl_common;

namespace config {
    using namespace config::kdl;
    auto inbound(Node&, InboundConfig&) -> std::expected<std::uint16_t, std::string>;

    [[gnu::cold, clang::minsize]] auto parse_user_limits(InboundConfig& inbound, Node const* block) -> std::expected<void, std::string> {
        auto& limits = inbound.user_limits;
        if (inbound.password_auth) limits.push_back({inbound.password_auth->username});
        if (inbound.admission)
            for (auto const& user : inbound.admission->users) limits.push_back({user.name});
        if (inbound.keyed)
            for (auto const& user : inbound.keyed->users) limits.push_back({user.name});
        if (inbound.quic_app)
            for (auto const& name : inbound.quic_app->principals) limits.push_back({name});
        if (inbound.http)
            for (auto const& user : inbound.http->users) limits.push_back({user.name});
        if (!block) return {};
        bool const extensible = limits.empty() && (inbound.plugin || (inbound.http && inbound.http->plugin) ||
            (inbound.quic_app && inbound.quic_app->label == QuicAppInbound::Label::plugin));
        if ((limits.empty() && !extensible) || block->tag || !block->arguments.empty() || !block->properties.empty() || block->children.empty())
            return error("user-limits requires an inbound with named users and one or more user entries");
        bool const streams = inbound.plugin || inbound.admission || inbound.quic_app || inbound.http;
        // Existing names stay in limits. Extensible entries borrow their
        // names from the source block, so growing limits cannot dangle keys.
        containers::FlatHashMap<std::string_view, std::size_t> users(extensible ? block->children.size() : limits.size());
        for (std::size_t i = 0; i < limits.size(); ++i) users.try_emplace(limits[i].name, i);
        for (auto const& row : block->children) {
            auto name = argument(row);
            if (row.name != "user" || !name || row.properties.empty() || !row.children.empty())
                return error("user-limits requires named users with connection or stream limits");
            auto found = users.find(std::string_view(*name));
            if (found == users.end()) {
                if (!extensible || !valid_name(*name)) return error("unknown or duplicate user-limits user");
                found = users.try_emplace(std::string_view(*name), limits.size()).first;
                limits.push_back({*name});
            }
            auto* target = &limits[found->second];
            if (target->connections || target->streams ||
                target->byte_quota || target->bytes_per_second || target->burst_bytes)
                return error("unknown or duplicate user-limits user");
            for (auto const& [field, value] : row.properties) {
                auto count = integer(value);
                if (!count) return error("user limit must be a nonnegative integer");
                if (field == "connections" && !target->connections && *count <= 65536) target->connections = *count;
                else if (field == "streams" && streams && !target->streams && *count <= 65536) target->streams = *count;
                else if (field == "byte-quota" && !target->byte_quota) target->byte_quota = *count;
                else if (field == "bytes-per-second" && !target->bytes_per_second && *count && *count <= 1000000000)
                    target->bytes_per_second = static_cast<std::uint32_t>(*count);
                else if (field == "burst-bytes" && !target->burst_bytes && *count && *count <= 16 * 1024 * 1024)
                    target->burst_bytes = static_cast<std::uint32_t>(*count);
                else return error("invalid, unsupported or duplicate user limit");
            }
            if (target->burst_bytes && !target->bytes_per_second)
                return error("burst-bytes requires bytes-per-second");
        }
        return {};
    }

    [[gnu::cold, clang::minsize]] auto inbound_with_limits(Node& node, InboundConfig& parsed) -> std::expected<void, std::string> {
        std::optional<Node> limits;
        auto found = std::ranges::find(node.children, std::string_view("user-limits"), &Node::name);
        if (found != node.children.end()) {
            if (std::ranges::find(std::next(found), node.children.end(), std::string_view("user-limits"), &Node::name)
                != node.children.end()) return error("duplicate user-limits");
            limits.emplace(std::move(*found));
            node.children.erase(found);
        }
        auto port = inbound(node, parsed);
        if (!port) return std::unexpected(std::move(port.error()));
        parsed.port = *port;
        return parse_user_limits(parsed, limits ? &*limits : nullptr);
    }
}
