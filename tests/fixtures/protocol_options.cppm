// Exercise option views from a third-party service with no parser dependency.
module;
#include <nexus/protocol_control.h>
export module fixture.options;
import std;

namespace fixture::options {
    using Text = std::string_view;
    auto view(nx_option_text text) noexcept -> Text {
        return text.data ? Text{text.data, text.size} : Text{};
    }

    struct Service {
        nx_counter_v1 counter{};
        int expected = 0;
        bool started = false;
        ~Service() {
            if (started) std::abort();
            if (counter.context) counter.release(counter.context);
        }
    };

    auto check_types(nx_option_node const& node) noexcept -> bool {
        if (view(node.name) != "entry" || view(node.tag) != "item" ||
            node.argument_count != 6 || node.property_count != 2 || node.child_count != 2) return false;
        auto a = node.arguments;
        auto p = node.properties;
        return a[0].kind == NX_OPTION_STRING && view(a[0].text) == "first" && view(a[0].tag) == "label" &&
            a[0].file == NX_OPTION_NO_FILE && a[1].kind == NX_OPTION_INT && a[1].i64 == -42 &&
            a[2].kind == NX_OPTION_UINT && a[2].u64 == UINT64_MAX &&
            a[3].kind == NX_OPTION_FLOAT && a[3].real == 1.25 && a[4].kind == NX_OPTION_NULL &&
            a[5].kind == NX_OPTION_NUMBER && view(a[5].text) == "18446744073709551616" &&
            view(p[0].name) == "enabled" && p[0].value.kind == NX_OPTION_BOOL && p[0].value.boolean == 1 &&
            view(p[1].name) == "password-file" && p[1].value.kind == NX_OPTION_STRING;
    }

    auto verify_files(nx_options_v1 const* opts, Service& service) noexcept -> int {
        auto& node = opts->nodes[0];
        auto& entry = node.children[0];
        auto& repeated = node.children[1];
        if (view(entry.name) != "data-file" || entry.argument_count != 1 ||
            view(repeated.name) != "data-file" || repeated.argument_count != 1 ||
            !nx_passwords_valid(opts->passwords) || opts->passwords->count != 3)
            return nx_options_error(opts, "data-file");
        auto& password = node.properties[1].value;
        nx_option_text ascii{}, binary{}, repeated_bytes{}, denied{};
        if (nx_options_password(opts, &password, &ascii) || view(ascii) != "fixture-local-value")
            return nx_options_error(opts, "password-file");
        if (nx_options_file(opts, entry.arguments, &binary) || view(binary) != Text("X\0Y\n", 4) ||
            nx_options_password(opts, entry.arguments, &denied) == 0 ||
            nx_options_file(opts, repeated.arguments, &repeated_bytes) ||
            view(repeated_bytes) != "fixture-local-value\r\n")
            return nx_options_error(opts, "data-file");
        auto& source = *opts->passwords;
        constexpr std::array<std::uint8_t, 32> sha256{
            0x82, 0xf9, 0x2b, 0xe9, 0xf8, 0x7c, 0x5b, 0x56,
            0xc2, 0xac, 0x3b, 0x33, 0x82, 0xd4, 0x6d, 0xea,
            0x21, 0xa1, 0x4a, 0x3c, 0x6e, 0x75, 0x65, 0xa9,
            0x18, 0x98, 0x0e, 0x0e, 0x68, 0x56, 0x75, 0x01,
        };
        constexpr std::array<std::uint8_t, 28> sha224{
            0x3d, 0x69, 0x41, 0x1d, 0xfb, 0xa0, 0x65, 0x47,
            0xdd, 0x7e, 0xd6, 0x97, 0x47, 0x1e, 0xd8, 0x56,
            0x0a, 0xe7, 0x41, 0xe8, 0xbb, 0x1c, 0x73, 0x8f,
            0x81, 0x5b, 0xf4, 0xde,
        };
        std::array<std::uint8_t, 32> first{}, second{};
        std::array<std::uint8_t, 28> shorter{};
        if (!source.digest(source.context, source.count, NX_SHA256, first.data(), first.size()) ||
            !source.digest(source.context, password.file, NX_SHA224, first.data(), first.size()) ||
            source.digest(source.context, password.file, NX_SHA256, first.data(), first.size()) ||
            source.digest(source.context, repeated.arguments[0].file, NX_SHA256, second.data(), second.size()) ||
            source.digest(source.context, repeated.arguments[0].file, NX_SHA224, shorter.data(), shorter.size()) ||
            first != sha256 || second != sha256 || shorter != sha224 ||
            !nx_options_file(opts, node.arguments, &denied) ||
            !opts->read_file(opts->context, source.count, &denied) ||
            view(binary) != Text("X\0Y\n", 4) || view(ascii) != "fixture-local-value")
            return nx_options_error(opts, "digest");
        if (!nx_options_counter(opts, &password, "../bad", 0, &service.counter) ||
            nx_options_counter(opts, &password, "serial", 5, &service.counter))
            return nx_options_error(opts, "counter");
        return NX_READY;
    }

    auto prepare(nx_options_v1 const* options, void** out) noexcept -> int {
        if (!out || !nx_options_valid(options)) return -1;
        *out = nullptr;
        auto service = std::unique_ptr<Service>(new(std::nothrow) Service{});
        if (!service) return -1;
        if (options->count == 1 && !options->nodes[0].name.data) {
            auto const& node = options->nodes[0];
            if (node.argument_count != 1 || node.arguments[0].kind != NX_OPTION_STRING ||
                view(node.arguments[0].text) != "raw") return nx_options_error(options, "mode");
        } else if (options->count) {
            if (options->count != 2 || !check_types(options->nodes[0]))
                return nx_options_error(options, "entry");
            if (verify_files(options, *service) != NX_READY) return -1;
            auto const& tail = options->nodes[1];
            if (view(tail.name) != "entry" || tail.tag.data || tail.argument_count != 1 || tail.child_count ||
                tail.property_count || tail.arguments[0].kind != NX_OPTION_STRING)
                return nx_options_error(options, "entry");
            auto value = view(tail.arguments[0].text);
            if (value == "conflict") return nx_options_conflict(options, "entry");
            if (value == "busy") service->expected = 1;
            else if (value == "exhausted") service->expected = -1;
            else if (value != "last") return nx_options_error_at(options, tail.name);
        }
        *out = service.release();
        return NX_READY;
    }

    constexpr nx_control_v1 control{
        NX_CONTROL_ABI, sizeof(nx_control_v1), NX_CONTROL_QUERY_STATUS, 16, prepare,
        [](void const*, std::uint32_t, nx_option_text, nx_control_stream*) noexcept { return "disabled"; },
        [](void*, nx_option_text, int, nx_control_result*) noexcept { return -1; },
        [](void*) noexcept { std::abort(); }
    };
    constexpr nx_service_v1 lifecycle{
        NX_SERVICE_ABI, sizeof(nx_service_v1),
        [](void* raw, void*, nx_service_emit) noexcept -> int {
            auto& self = *static_cast<Service*>(raw);
            if (self.started) std::abort();
            if (self.counter.context) {
                std::uint64_t before{}, next{};
                auto& c = self.counter;
                if (c.try_next(c.context, &before) != self.expected) return -1;
                if (!self.expected && (c.try_next(c.context, &next) || next != before + 1)) return -1;
            }
            self.started = true;
            return NX_READY;
        },
        nullptr,
        [](void* raw) noexcept {
            auto& self = *static_cast<Service*>(raw);
            if (!std::exchange(self.started, false)) std::abort();
        },
        nullptr
    };
    constexpr nx_extension extension{NX_CONTROL_EXTENSION, &control};
    constexpr auto descriptor = [] {
        nx_protocol_v4 desc{};
        desc.version = NX_PROTOCOL_ABI;
        desc.size = sizeof(desc);
        desc.capabilities = NX_SERVICE;
        desc.release = [](void* raw) noexcept { delete static_cast<Service*>(raw); };
        desc.service = &lifecycle;
        desc.extensions = &extension;
        desc.extension_count = 1;
        desc.name = "options";
        return desc;
    }();
}

NX_PLUGIN_ENTRY(options) { return &fixture::options::descriptor; }
