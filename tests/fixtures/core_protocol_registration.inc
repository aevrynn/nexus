namespace {
auto check_protocol_registration() -> void {
    static int instance;
    static constexpr nx_configure_v1 factory{NX_CONFIGURE_ABI, sizeof(nx_configure_v1),
        [](nx_host_v1 const*, uint32_t, nx_options_v1 const*) -> void* { return &instance; }};
    static constexpr nx_extension extensions[]{{NX_CONFIGURE_EXTENSION, &factory}};
    static const nx_protocol_v4 local{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_INBOUND,
        .release = [](void*) { ++instance; },
        .open = [](void const*) -> void* { return &instance; },
        .close = [](void*) {},
        .handshake = [](void*, nx_destination*, uint8_t*, size_t, size_t, size_t*) { return -1; },
        .name = "local",
        .extensions = extensions, .extension_count = std::size(extensions),
    };
    require(nexus_core_register_protocol(nullptr) != 0);
    require(nexus_core_register_protocol(&local) == 0);
    require(nexus_core_register_protocol(&local) != 0);
#ifdef MCPP_FEATURE_VLESS
    // Reserve selected IDs before the first lookup, even for an unloaded DSO.
    static auto const reserved = [] {
        auto descriptor = local;
        descriptor.name = "vless";
        return descriptor;
    }();
    require(nexus_core_register_protocol(&reserved) == 2);
#endif
    auto invalid = local;
    invalid.name = "bad/path";
    require(nexus_core_register_protocol(&invalid) != 0);
    invalid.name = "old";
    invalid.version = NX_PROTOCOL_ABI - 1;
    require(nexus_core_register_protocol(&invalid) != 0);
    invalid.version = NX_PROTOCOL_ABI;
    invalid.size = sizeof(invalid) - 1;
    require(nexus_core_register_protocol(&invalid) != 0);

    // Registration is order independent. The whole graph is resolved on check.
    auto descriptor = [](char const* name, std::span<nx_requirement const> dependencies) {
        auto api = local;
        api.name = name;
        api.requires_modules = dependencies.data();
        api.requirement_count = dependencies.size();
        return api;
    };
    static constexpr nx_requirement left[]{{"left", NX_INBOUND}};
    static constexpr nx_requirement right[]{{"right", NX_INBOUND}};
    static constexpr nx_requirement both[]{{"first", NX_INBOUND}, {"second", NX_INBOUND}};
    static constexpr nx_requirement leaf[]{{"local", NX_INBOUND}};
    static constexpr nx_requirement unsupported[]{{"local", NX_OUTBOUND}};
    static constexpr nx_requirement repeated[]{{"local", NX_INBOUND}, {"local", NX_OUTBOUND}};
    static const nx_protocol_v4 modules[]{
        descriptor("left", right), descriptor("right", left),
        descriptor("diamond", both), descriptor("first", leaf), descriptor("second", leaf),
        descriptor("unsupported", unsupported)
    };
    for (auto const& api : modules) require(nexus_core_register_protocol(&api) == 0);
    auto duplicate = descriptor("duplicate", repeated);
    require(nexus_core_register_protocol(&duplicate) != 0);
    auto dir = make_temp_dir("nexus-static-plugin");
    auto file = dir / "local.kdl";
    auto check = [&](char const* name) {
        std::ofstream(file) << R"(libraries { - "demo" module=")" << name << R"("; }
inbounds { demo "in" { listen host="127.0.0.1" port=1080; }; }
outbounds { direct; }
routing { final "direct"; }
)";
        return nexus_core_check_config(file.c_str()) == 0;
    };
    require(!check("left"));
    require(!check("right"));
    require(!check("unsupported"));
    require(instance == 0);
    require(check("local") && instance > 0);
    require(check("diamond"));
    std::filesystem::remove_all(dir);
}
}
