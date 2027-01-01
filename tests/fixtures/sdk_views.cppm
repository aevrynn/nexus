module;
#include <nexus/protocol_plugin.hpp>
export module fixture.sdk_views;
import std;
import plugin.sdk.box;
import plugin.sdk.stun;

namespace {
    using namespace nexus::plugin;
    static_assert(nexus::box::nonce_size == 24);
    static_assert(nexus::stun::header_size == 20);
    int destroyed;
    auto destroy(nx_aead*) noexcept -> void { ++destroyed; }
    auto expect(bool result, std::source_location here = std::source_location::current()) -> void {
        if (!result) throw here;
    }

    auto check() -> void {
        destroyed = 0;
        constexpr auto desc = descriptor("sample", NX_INBOUND);
        expect(nx_protocol_valid(&desc));
        auto short_root = desc;
        --short_root.size;
        expect(!nx_protocol_valid(&short_root));
        auto old_root = desc;
        --old_root.version;
        expect(!nx_protocol_valid(&old_root));
        auto dependencies = desc;
        nx_requirement needs[] = {{"mesh", NX_ENDPOINT}, {"mesh", NX_INBOUND}};
        dependencies.requires_modules = needs;
        dependencies.requirement_count = 2;
        expect(!nx_protocol_valid(&dependencies));
        needs[1].name = "other";
        expect(nx_protocol_valid(&dependencies));
        needs[1].name = "../path";
        expect(!nx_protocol_valid(&dependencies));
        static_assert(desc.version == NX_PROTOCOL_ABI && desc.size == sizeof(desc));
        nx_transport_v1 transport{NX_TRANSPORT_ABI, sizeof(nx_transport_v1),
            [](const void*, uint32_t, const nx_destination*, uint64_t) -> void* { return nullptr; },
            [](void*) {}, nullptr, nullptr};
        expect(nx_transport_valid(&transport, NX_INBOUND) && nx_transport_valid(&transport, NX_OUTBOUND));
        expect(!nx_transport_valid(&transport, NX_ENDPOINT));
        transport.size = offsetof(nx_transport_v1, accept_local);
        expect(!nx_transport_valid(&transport, NX_INBOUND));
        static int resource_value;
        resource_value = 0;
        nx_resource_v1 resource{NX_RESOURCE_ABI, sizeof(nx_resource_v1), NX_RESOURCE_BATCH,
            []() -> void* { return &resource_value; },
            [](void* p) { resource_value = p == &resource_value ? resource_value + 1 : -1; }};
        auto provider = desc;
        provider.resource = &resource;
        auto factory = nx_protocol_resource(&provider, NX_RESOURCE_BATCH);
        expect(factory && !nx_protocol_resource(&provider, NX_RESOURCE_LISTENERS));
        factory->destroy(factory->create());
        expect(resource_value == 1);
        provider.size = offsetof(nx_protocol_v4, resource);
        expect(!nx_protocol_resource(&provider, NX_RESOURCE_BATCH));
        provider.size = sizeof(provider);
        resource.size = offsetof(nx_resource_v1, destroy);
        expect(!nx_protocol_resource(&provider, NX_RESOURCE_BATCH));
        resource.size = sizeof(resource);
        resource.destroy = nullptr;
        expect(!nx_protocol_resource(&provider, NX_RESOURCE_BATCH));
        struct Extension { uint32_t version, size, value; };
        constexpr Extension old{1, sizeof(Extension), 32}, current{2, sizeof(Extension), 64}, short_table{1, 4, 0};
        nx_setup_v1 setup{NX_SETUP_ABI, sizeof(nx_setup_v1), 1, 0,
            [](const nx_host_v1*, const char*, size_t, const nx_passwords_v1*) -> void* { return nullptr; },
            [](const void*, uint64_t*, const nx_destination*, uint8_t*, size_t, size_t, size_t*) { return NX_READY; }};
        nx_extension table_entry{NX_SETUP_EXTENSION, &setup};
        provider.extensions = &table_entry;
        provider.extension_count = 1;
        expect(extension(&provider, NX_SETUP_EXTENSION, NX_SETUP_ABI, nx_setup_valid) == &setup);
        --setup.size;
        expect(!extension(&provider, NX_SETUP_EXTENSION, NX_SETUP_ABI, nx_setup_valid));
        ++setup.size;
        setup.requirements = 0x80000000u;
        expect(!nx_setup_valid(&setup));
        setup.requirements = NX_SETUP_PASSWORD | NX_SETUP_TLS;
        expect(nx_setup_valid(&setup));
        setup.words = 8193;
        expect(!extension(&provider, NX_SETUP_EXTENSION, NX_SETUP_ABI, nx_setup_valid));
        const nx_extension entries[] = {{nullptr, &old}, {"abc", nullptr}, {"short", &short_table},
                                        {"abc", &old}, {"abc", &current}};
        provider.extensions = entries;
        provider.extension_count = 5;
        expect(nx_protocol_extension(&provider, "abc", 2) == &current);
        expect(nx_protocol_extension(&provider, "abc", 1) == &old);
        expect(!nx_protocol_extension(&provider, "abc", 3) && !nx_protocol_extension(&provider, "short", 1));
        expect(!nx_protocol_extension(&provider, "ab", 1) && !nx_protocol_extension(&provider, nullptr, 1));
        provider.extension_count = SIZE_MAX;
        expect(!nx_protocol_extension(&provider, "abc", 1));
        provider.extension_count = 5;
        provider.size = offsetof(nx_protocol_v4, extension_count);
        expect(!nx_protocol_extension(&provider, "abc", 1));
        uint8_t storage[9]{};
        nx_buffer raw{storage, sizeof(storage), 2, 4};
        buffer b(raw);
        expect(b.valid() && b.data().size() == 4 && b.prepend(3).empty());
        expect(b.prepend(2).size() == 2 && b.append(3).size() == 3);
        expect(b.data().data() == storage && b.consume(1) && b.trim(8));
        expect(!b.consume(1) && !b.trim(1));
        nx_crypto_v1 crypto{};
        crypto.version = NX_CRYPTO_ABI;
        crypto.size = sizeof(crypto);
        crypto.create = [](uint32_t, const uint8_t* ptr, size_t) {
            return reinterpret_cast<nx_aead*>(const_cast<uint8_t*>(ptr));
        };
        crypto.destroy = destroy;
        nx_host_v1 host{};
        host.version = NX_HOST_ABI;
        host.crypto = &crypto;
        expect(!make_key(&host, NX_AES_128_GCM, storage));
        host.size = sizeof(host);
        crypto.size = offsetof(nx_crypto_v1, destroy) + sizeof(crypto.destroy);
        expect(nx_crypto_v1_has_keys(&crypto) && !nx_crypto_v1_valid(&crypto));
        --crypto.size;
        expect(!make_key(&host, NX_AES_128_GCM, storage));
        ++crypto.size;
        {
            auto k = make_key(&host, NX_AES_128_GCM, storage);
            expect(k != nullptr);
        }
        expect(destroyed == 1);
    }
}

NX_PLUGIN_ENTRY(sdk_views) {
    static constexpr auto api = nexus::plugin::descriptor("views", NX_INBOUND);
    try {
        check();
        return &api;
    } catch (std::source_location const& here) {
        std::printf("Failed SDK check at %s:%u\n", here.file_name(), here.line());
    } catch (...) {
        std::puts("Unexpected exception in SDK consumer");
    }
    return nullptr;
}
