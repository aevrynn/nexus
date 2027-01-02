#pragma once
#include "../../include/nexus/protocol_http_record.h"

inline auto grpc_test_profile(std::string_view service, std::string_view authority, bool secure)
    -> std::expected<grpc::RequestProfile, grpc::HeaderStatus> {
    auto module = relay::plugin_descriptor("module:grpc", {}, NX_TRANSPORT);
    auto* codec = module ? nx_protocol_http_record(*module) : nullptr;
    if (!nx_http_record_valid(codec)) return std::unexpected(grpc::HeaderStatus::malformed);
    return grpc::RequestProfile::create(service, authority, secure, codec, nx_protocol_http_tunnel(*module));
}
