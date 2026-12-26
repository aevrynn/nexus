module packet.tun_default_policy;
import std;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.netlink_socket;
import platform.netlink_watch;
import platform.ipv4_reverse_path;
import platform.routing_rule;
import packet.tun_network_records;
import packet.tun_network_requests;
import packet.tun_network_view;

namespace packet {
    namespace {
        namespace abi = platform::netlink_abi;
        namespace nl = platform::netlink;
        namespace routing = platform::routing;
        namespace net = tun_network_detail;
        using Route = net::GatewayRouteRecord;
        using Filter = routing::reverse_path_detail::Entry;

        struct Header {
            std::int32_t index;
            std::uint32_t capture_priority;
            std::uint32_t filters;
        };
        struct OriginalFilter {
            std::int32_t index, original;
            std::array<char, 16> name;
        };

        // Netlink records are a description of expected kernel state. Decode
        // them back to typed values. Never send bytes from the file to a socket.
        auto append(std::string& out, nl::Request request) -> bool {
            if (!request.valid()) return false;
            request.stamp(0, 0);
            auto bytes = request.bytes();
            out.append(reinterpret_cast<char const*>(bytes.data()), bytes.size());
            return true;
        }
    }

    auto TunPolicyRecovery::encode(TunDefaultPolicy<> const& policy, std::string& bytes) -> bool {
        Header header{policy.index_, policy.capture_priority_, 0};
        auto offset = bytes.size();
        bytes.resize(offset + sizeof(header));
        policy.reverse_.for_each_change([&](Filter const& entry) {
            if (entry.index == policy.index_) return;
            OriginalFilter value{entry.index, entry.original, entry.name};
            bytes.append(reinterpret_cast<char const*>(&value), sizeof(value));
            ++header.filters;
        });
        std::memcpy(bytes.data() + offset, &header, sizeof(header));
        bool ok = true;
        policy.rules_.for_each([&](auto const& e) {
            ok &= append(bytes, routing::rule_request(e.value, true));
        });
        // The kernel removes all routes tied to the transient device.
        policy.routes_.for_each([&](auto const& e) {
            if (e.value.index != static_cast<std::uint32_t>(policy.index_))
                ok &= append(bytes, net::route_record_request(e.value, true));
        });
        return ok;
    }

    auto TunPolicyRecovery::restore(std::span<std::uint8_t const> bytes,
                                    std::chrono::steady_clock::time_point deadline) -> bool {
        auto header = nl::native<Header>(bytes);
        TunDefaultOptions const options;
        if (!header || header->index <= 0 || header->capture_priority < options.priority ||
            header->capture_priority > 32765 || header->filters > 65) return false;
        bytes = bytes.subspan(sizeof(Header));
        std::array<OriginalFilter, 65> filters;
        for (auto& filter : std::span(filters).first(header->filters)) {
            auto value = nl::native<OriginalFilter>(bytes);
            if (!value || value->index <= 0 || value->index == header->index ||
                value->original < 0 || value->original > 1 || !tun_policy_detail::valid_ifname(value->name)) return false;
            filter = *value;
            bytes = bytes.subspan(sizeof(OriginalFilter));
        }

        TunDefaultPolicy<> policy;
        policy.index_ = header->index;
        policy.capture_priority_ = header->capture_priority;
        auto parsed = nl::messages(bytes, [&](nl::Message msg) -> std::expected<void, nl::Failure> {
            if (msg.header.nlmsg_type == abi::RTM_NEWRULE) {
                auto rule = routing::parse_rule(msg);
                if (!rule || rule->complex || rule->protocol != abi::RTPROT_STATIC ||
                    rule->priority < options.priority || rule->priority > 32765 ||
                    policy.rules_.size() >= 2 * (32766 - options.priority)) return nl::fail(nl::Error::protocol);
                bool guard = rule->action == abi::FR_ACT_UNREACHABLE && !rule->table;
                bool lookup = rule->action == abi::FR_ACT_TO_TBL && (rule->table == options.bypass_table ||
                              rule->table == options.capture_table || rule->table == options.route_table);
                if (!guard && !lookup) return nl::fail(nl::Error::protocol);
                policy.rules_.push_back({*rule});
            } else if (msg.header.nlmsg_type == abi::RTM_NEWROUTE) {
                auto route = net::parse_route<Route>(msg);
                if (!route || route->complex || route->protocol != abi::RTPROT_STATIC ||
                    policy.routes_.size() >= 64 + 2 * max_tun_excludes) return nl::fail(nl::Error::protocol);
                if (route->table == options.route_table && route->type == abi::RTN_THROW &&
                    !route->index && route->priority == 1023) {
                    policy.use_route_table_ = true;
                    policy.enabled_[route->destination.family == 4 ? 0 : 1] = true;
                } else if (route->table != options.bypass_table || route->type != abi::RTN_UNICAST ||
                           !route->index || route->index == static_cast<std::uint32_t>(policy.index_))
                    return nl::fail(nl::Error::protocol);
                policy.routes_.push_back({*route});
            } else return nl::fail(nl::Error::protocol);
            return {};
        });
        if (!parsed || !policy.rules_.size() || !policy.open_channels()) return false;
        // Pending device reads can briefly outlive a killed process. The watch
        // was opened before the first dump, so a final DELLINK cannot be lost.
        for (;;) {
            auto link = net::View(policy.socket_, policy.index_, deadline).link();
            if (!link) return false;
            if (!*link) break;
            auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - nl::Clock::now()).count();
            if (remaining <= 0) return false;
            abi::pollfd fd{policy.native_handle(), abi::POLLIN, 0};
            int ready = abi::poll(&fd, 1, static_cast<int>(remaining));
            if (ready < 0 && std::error_code(*abi::__errno_location(), std::generic_category()) == std::errc::interrupted)
                continue;
            if (ready <= 0 || !(fd.revents & abi::POLLIN) || !policy.observe()) return false;
        }

        // A crash can leave any subset of the staged transaction installed.
        // Match exact, unique records before reusing normal reverse-order cleanup.
        policy.rebuild_route_index();
        auto table = policy.dump_route_table(deadline);
        if (!table) return false;
        bool complete = true;
        auto claim = [&](auto& entry) {
            auto matches = policy.count(entry.value, deadline, true);
            if (!matches || *matches > 1) {
                complete = false;
                return;
            }
            if (*matches == 1) entry.owned = entry.attempted = true;
        };
        policy.rules_.for_each(claim);
        policy.routes_.for_each([&](auto& entry) {
            if (entry.value.table != options.route_table) return claim(entry);
            auto it = table->find(tun_policy_detail::route_key(entry.value));
            if (it == table->end()) return;
            if (it->second.second != 1) complete = false;
            else if (it->second.first == entry.value) entry.owned = entry.attempted = true;
        });
        for (auto const& filter : std::span(filters).first(header->filters))
            if (!policy.reverse_.resume(filter.index, filter.name, filter.original)) complete = false;
        (void)policy.stop(deadline);
        return complete && policy.drained();
    }
}
