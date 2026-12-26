export module desktop.workspace_json;

import std;
import desktop.mini_json;
import desktop.workspace_models;

export namespace desktop::ws_codec {
    auto node_from_json(JsonObject const& obj) -> NodeConfig;
    auto outbound_to_json(OutboundItem const& ob) -> JsonValue;
    auto outbound_payload_json(OutboundItem const& ob, std::string_view tag, bool pinned) -> std::string;
    auto outbound_from_json(JsonObject const& o) -> OutboundItem;
    auto group_to_json(GroupItem const& g) -> JsonValue;
    auto group_from_json(JsonObject const& o) -> GroupItem;
    auto sub_to_json(SubscriptionItem const& s) -> JsonValue;
    auto sub_from_json(JsonObject const& o) -> SubscriptionItem;
    auto raw_config_to_json(RawConfigItem const& r) -> JsonValue;
    auto raw_config_from_json(JsonObject const& o) -> RawConfigItem;
    auto routing_scheme_to_json(RoutingScheme const& rs) -> JsonValue;
    auto routing_scheme_from_json(JsonObject const& o) -> RoutingScheme;
    auto dns_to_json(DnsConfig const& d) -> JsonValue;
    auto dns_from_json(JsonObject const& o) -> DnsConfig;
    auto rule_set_to_json(RuleSetAsset const& a) -> JsonValue;
    auto rule_set_from_json(JsonObject const& o) -> RuleSetAsset;
    auto http_client_to_json(HttpClientConfig const& c) -> JsonValue;
    auto http_client_from_json(JsonObject const& o) -> HttpClientConfig;
    auto workspace_v2_to_json_value(WorkspaceDocument const& doc) -> JsonValue;
    auto workspace_v2_from_json_object(JsonObject const& root) -> WorkspaceDocument;
}

namespace desktop::ws_codec {
    auto node_extra_to_json(NodeExtraConfig const& e) -> JsonValue;
    auto read_node_extra(JsonObject const& o, NodeExtraConfig& e) -> void;
    auto pairs_to_obj(std::vector<std::pair<std::string, std::string>> const& items) -> JsonValue;
    auto pairs_from_obj(JsonObject const& parent, std::string_view key)
        -> std::vector<std::pair<std::string, std::string>>;
}
