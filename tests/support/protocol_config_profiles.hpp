#pragma once

namespace {
    auto test_plugin_files() -> bool {
        // File numbering is identical in discovery and in the borrowed ABI
        // view. Repeated nodes and repeated values are distinct assignments.
        config::PluginSpec spec{.structured_options = config::PluginSpec::parse_options(R"(
            auth password-file="/one" hint="ignore" {
                key-file "/two" "/three"
                key-file "/two"
            }
        )").value()};
        std::vector<std::string_view> files;
        if (!config::kdl::plugin_files(spec.structured_options, files) ||
            files != std::vector<std::string_view>{"/one", "/two", "/three", "/two"}) return false;
        relay::plugin::Options projection;
        if (!projection.assign(spec)) return false;
        auto copy = spec;
        if (copy.structured_options.nodes().data() != spec.structured_options.nodes().data()) return false;
        auto relative = config::PluginSpec::parse_options("key-file \"/ok\"; key-file \"relative\"");
        if (!relative || config::kdl::plugin_files(*relative, files) || files.size() != 4) return false;
        auto broken = config::PluginSpec::parse_options("token-file \"credential");
        if (broken || broken.error().contains("credential")) return false;
        // The projection must pin the subtree even after both specs go away.
        spec = {};
        copy = {};
        auto const* node = projection.get()->nodes;
        if (!node || node->property_count != 2 || node->child_count != 2 ||
            node->properties[0].value.file != 0 || node->properties[1].value.file != NX_OPTION_NO_FILE ||
            node->children[0].arguments[0].file != 1 || node->children[0].arguments[1].file != 2 ||
            node->children[1].arguments[0].file != 3) return false;
        auto text = node->children[0].arguments[1].text;
        if (std::string_view{text.data, text.size} != "/three" || files[2].data() != text.data) return false;
        auto typed = config::PluginSpec::parse_options("flag #true -1 1.5 #null");
        if (!typed || !projection.assign(*typed) || projection.get()->count != 1) return false;
        auto& flag = projection.get()->nodes[0];
        if (flag.argument_count != 4 || flag.arguments[0].kind != NX_OPTION_BOOL || !flag.arguments[0].boolean ||
            flag.arguments[1].kind != NX_OPTION_INT || flag.arguments[1].i64 != -1 ||
            flag.arguments[2].kind != NX_OPTION_FLOAT || flag.arguments[2].real != 1.5 ||
            flag.arguments[3].kind != NX_OPTION_NULL) return false;
        // A reload reparses the block. Compare nested properties and
        // arguments exactly as the role factory sees them.
        auto original = config::PluginSpec::parse_options("group { v #nan offset=-0.0; }");
        auto repeated = config::PluginSpec::parse_options("group { v #nan offset=-0.0; }");
        auto changed = config::PluginSpec::parse_options("group { v #nan offset=0.0; }");
        if (!original || !repeated || !changed || *original != *repeated || *original == *changed) return false;
        if (!projection.assign(*original)) return false;
        auto const& v = projection.get()->nodes[0].children[0];
        if (v.argument_count != 1 || v.arguments[0].kind != NX_OPTION_FLOAT || !std::isnan(v.arguments[0].real) ||
            v.property_count != 1 || v.properties[0].value.kind != NX_OPTION_FLOAT ||
            !std::signbit(v.properties[0].value.real)) return false;
        std::string storage;
        spec.options = "opaque";
        spec.structured_options = *typed;
        return !spec.option_text(storage) && !projection.assign(spec);
    }

    // Keep the production KDL projection and file indices. Substitute
    // fixture contents only for the private files referred to by these
    // configuration examples. No configured path is opened.
    struct ProfileOptions {
        relay::plugin::Options projection;
        nx_options_v1 source{};

        explicit ProfileOptions(config::PluginSpec const& spec) {
            if (!spec.structured_options || !projection.assign(spec)) return;
            source = *projection.get();
            if (spec.library == "builtin:wireguard") {
                source.read_file = [](void*, std::size_t, nx_option_text* bytes) {
                    *bytes = {"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", 44};
                    return 0;
                };
            } else if (spec.library == "builtin:tuic") {
                source.read_file = [](void*, std::size_t i, nx_option_text* bytes) {
                    *bytes = i == 0 ? nx_option_text{"11111111-1111-1111-1111-111111111111", 36} :
                                      nx_option_text{"fixture", 7};
                    return i < 2 ? 0 : -1;
                };
            } else {
                source.read_file = [](void*, std::size_t i, nx_option_text* bytes) {
                    *bytes = {"fixture", 7};
                    return i == 0 ? 0 : -1;
                };
            }
        }
    };

    auto shadow_settings(config::PluginSpec const& spec, shadowtls::Configuration& cfg)
        -> std::expected<void, std::string> {
        ProfileOptions options(spec);
        if (spec.library != "builtin:shadowtls" || !nx_options_valid(&options.source))
            return std::unexpected("binding");
        if (auto ok = cfg.parse(options.source); !ok) return std::unexpected(std::string(ok.error()));
        return {};
    }

    auto tuic_settings(config::PluginSpec const& spec, std::uint32_t role, bool early,
                       bool over_stream = false, std::uint32_t congestion = NX_QUIC_CUBIC) -> bool {
        ProfileOptions options(spec);
        nx_quic_settings settings{};
        auto* raw = tuic_plugin::prepare(relay::plugin::key_services()->host, role, &options.source, &settings);
        std::unique_ptr<tuic_plugin::Profile> profile(static_cast<tuic_plugin::Profile*>(raw));
        return spec.library == "builtin:tuic" && profile && profile->server == (role == NX_INBOUND) &&
               profile->over_stream == over_stream && bool(settings.flags & NX_QUIC_ZERO_RTT) == early &&
               settings.congestion == congestion;
    }

    auto masque_settings(config::Http3TunnelPlan const& carrier) -> std::unique_ptr<plugin::masque::Config> {
        auto const& spec = carrier.application;
        if (spec.library != "builtin:masque" || spec.protocol != "masque") return {};
        ProfileOptions options(spec);
        nx_quic_settings settings{};
        auto* raw = plugin::masque::prepare(relay::plugin::key_services()->host, NX_OUTBOUND, false,
                                            &options.source, &settings);
        return std::unique_ptr<plugin::masque::Config>(static_cast<plugin::masque::Config*>(raw));
    }

    auto wireguard_settings(config::WireGuardEndpoint const& carrier, std::chrono::seconds keepalive) -> bool {
        if (carrier.application.library != "builtin:wireguard") return false;
        ProfileOptions options(carrier.application);
        auto* raw = wireguard::config::prepare(relay::plugin::key_services(), &options.source, 0);
        std::unique_ptr<wireguard::Profile> profile(static_cast<wireguard::Profile*>(raw));
        auto reserved = wireguard::ReservedProfile::create(wireguard::Provider::warp,
                                                           std::array<std::uint8_t, 3>{1, 2, 3});
        return reserved && profile && profile->peers.size() == 1 && profile->peers.front().reserved == *reserved &&
               profile->mtu == carrier.l3.mtu && profile->peers.front().persistent_keepalive == keepalive;
    }
}
