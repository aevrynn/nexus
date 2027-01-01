module;
#include "../../../include/nexus/protocol_options.h"

export module relay.plugin_options;
import std;
import boringssl;
import config.kdl_common;
import config.service_types;
import glaze;
import platform.os_fs;
import rulefile;

namespace relay::plugin::options_detail {
    using Nodes = std::span<glaze::KdlNode const>;

    constexpr auto text(std::string_view value) noexcept -> nx_option_text {
        return {value.data(), value.size()};
    }

    auto tag(std::optional<std::string> const& value) noexcept -> nx_option_text {
        return value ? text(*value) : nx_option_text{};
    }

    // Accept schema names, never paths, line breaks or format strings.
    auto identifier(nx_option_text name) noexcept -> bool {
        if (!name.data || !name.size || name.size > 255) return false;
        for (char c : std::string_view{name.data, name.size}) {
            if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                !(c >= '0' && c <= '9') && c != '_' && c != '-') return false;
        }
        return true;
    }

    // Keep only the derived path and the monotonic floor after configure.
    // The plugin can reserve an increment but cannot replace file contents
    // or change the path. The lock also serializes other running generations.
    class Counter final : private nx_counter_v1 {
        std::string path_, lock_;
        std::mutex mutex_;
        std::uint64_t next_;

        explicit Counter(std::string path, std::uint64_t initial)
            : nx_counter_v1{NX_COUNTER_ABI, sizeof(nx_counter_v1), nullptr, advance, destroy},
              path_(std::move(path)), lock_(path_ + ".lock"), next_(initial) {
            context = static_cast<nx_counter_v1*>(this);
        }

        auto reload(platform::OsFileStat const& snapshot) -> bool {
            if (!snapshot.exists) {
                // stat_file deliberately conflates absence and errors.
                std::error_code ec;
                auto status = std::filesystem::symlink_status(path_, ec);
                return ec == std::errc::no_such_file_or_directory || (!ec && !std::filesystem::exists(status));
            }
            if (!snapshot.is_regular) return false;
            auto file = rulefile::read_private_file(path_);
            if (!file) return false;
            auto bytes = file->bytes();
            std::string_view input{bytes.data(), bytes.size()};
            constexpr std::string_view spaces = " \t\r\n";
            auto first = input.find_first_not_of(spaces);
            if (first == input.npos) return false;
            auto last = input.find_last_not_of(spaces) + 1;
            std::uint64_t current;
            auto [end, ec] = std::from_chars(input.data() + first, input.data() + last, current);
            if (ec != std::errc{} || end != input.data() + last) return false;
            next_ = std::max(next_, current);
            return true;
        }

        auto reserve(std::uint64_t& out) -> int {
            std::unique_lock guard(mutex_, std::try_to_lock);
            if (!guard) return 1;
            auto lock = rulefile::try_acquire_exclusive_file_lock(lock_);
            if (!lock) return -1;
            if (!*lock) return 1;
            auto snapshot = platform::stat_file(path_, false);
            if (!reload(snapshot) || next_ == UINT64_MAX) return -1;
            auto data = std::to_string(next_ + 1);
            data.push_back('\n');
            if (!rulefile::replace_file(path_, data, &snapshot)) return -1;
            out = next_++;
            return 0;
        }

        static auto from(void* context) noexcept -> Counter* {
            return static_cast<Counter*>(static_cast<nx_counter_v1*>(context));
        }
        static auto advance(void* context, std::uint64_t* out) noexcept -> int {
            if (!context || !out) return -1;
            try { return from(context)->reserve(*out); }
            catch (...) { return -1; }
        }
        static auto destroy(void* context) noexcept -> void { delete from(context); }

    public:
        static auto open(std::string_view source, nx_option_text name, std::uint64_t initial,
                         nx_counter_v1& out) -> int {
            if (!identifier(name)) return -1;
            std::string path{source};
            path.append(".").append(name.data, name.size).append(".counter");
            auto counter = std::unique_ptr<Counter>(new Counter(std::move(path), initial));
            if (!counter->reload(platform::stat_file(counter->path_, false))) return -1;
            out = *static_cast<nx_counter_v1*>(counter.release());
            return 0;
        }
    };

    // Counted when the block's credential references were indexed.
    using Layout = config::kdl::OptionBlock::Layout;

    template<class T>
    auto array(std::size_t count) -> std::unique_ptr<T[]> {
        return count ? std::make_unique_for_overwrite<T[]>(count) : nullptr;
    }

    struct File {
        std::string_view path;
        bool digest_only;
        mutable std::optional<rulefile::PrivateFile> storage;

        auto read() const -> std::span<char const> {
            if (!storage) {
                auto file = rulefile::read_private_file(path);
                if (!file) return {};
                storage.emplace(std::move(*file));
            }
            return storage->bytes();
        }
    };

    // Only the C table and its views cross the ABI. Callbacks receive
    // the unchanged table address, including the digest callback.
    struct State final : nx_options_v1 {
        std::vector<File> files;
        nx_passwords_v1 source;
        std::string field;
        bool conflict = false;

        State() noexcept
            : nx_options_v1{NX_OPTIONS_ABI, sizeof(nx_options_v1), nullptr, 0, nullptr,
                            nullptr, read, report, counter, {}, 0},
              source{NX_PASSWORDS_ABI, sizeof(nx_passwords_v1), nullptr, 0, digest} {
            source.context = context = static_cast<nx_options_v1*>(this);
        }
        State(State const&) = delete;
        auto operator=(State const&) -> State& = delete;

        auto add(std::string_view path, bool digest_only) -> std::size_t {
            files.push_back({path, digest_only, {}});
            source.count = files.size();
            passwords = &source;
            return source.count - 1;
        }

        static auto file(void const* context, std::size_t index) noexcept -> File const* {
            if (!context) return nullptr;
            auto& state = *static_cast<State const*>(static_cast<nx_options_v1 const*>(context));
            if (state.passwords != &state.source || index >= state.files.size()) return nullptr;
            return &state.files[index];
        }

        static auto read(void* context, std::size_t index, nx_option_text* out) noexcept -> int {
            if (!out) return -1;
            *out = {};
            auto input = file(context, index);
            if (!input || input->digest_only) return -1;
            try {
                auto bytes = input->read();
                if (bytes.empty()) return -1;
                *out = {bytes.data(), bytes.size()};
                return 0;
            } catch (...) { return -1; }
        }

        static auto digest(void const* context, std::size_t index, std::uint32_t algorithm,
                           std::uint8_t* out, std::size_t length) noexcept -> int {
            auto input = file(context, index);
            if (!input || !out || !((algorithm == NX_SHA224 && length == 28) ||
                                     (algorithm == NX_SHA256 && length == 32))) return -1;
            try {
                // Digest-only users need no retained plaintext or intermediate
                // digest allocation. Release the private buffer on this return.
                auto temporary = !input->storage;
                auto bytes = input->read();
                struct Erase {
                    File const* file;
                    ~Erase() { if (file) file->storage.reset(); }
                } erase{temporary ? input : nullptr};
                if (!bytes.empty() && bytes.back() == '\n') {
                    bytes = bytes.first(bytes.size() - 1);
                    if (!bytes.empty() && bytes.back() == '\r') bytes = bytes.first(bytes.size() - 1);
                }
                if (bytes.empty() || bytes.size() > 4096) return -1;
                unsigned int written = 0;
                auto md = algorithm == NX_SHA224 ? boringssl::EVP_sha224() : boringssl::EVP_sha256();
                auto raw = reinterpret_cast<std::uint8_t const*>(bytes.data());
                if (boringssl::EVP_Digest(raw, bytes.size(), out, &written, md, nullptr) && written == length)
                    return 0;
                boringssl::ERR_clear_error();
                boringssl::OPENSSL_cleanse(out, length);
                return -1;
            } catch (...) { return -1; }
        }

        static auto counter(void* context, std::size_t index, nx_option_text name, std::uint64_t initial,
                            nx_counter_v1* out) noexcept -> int {
            auto input = file(context, index);
            if (!input || !out || input->digest_only) return -1;
            try {
                if (input->read().empty()) return -1;
                return Counter::open(input->path, name, initial, *out);
            } catch (...) { return -1; }
        }

        static auto report(void* context, nx_option_text name, std::uint32_t reason) noexcept -> void {
            if (!context) return;
            auto& state = *static_cast<State*>(static_cast<nx_options_v1*>(context));
            if (!state.field.empty()) return;
            try {
                if (identifier(name)) state.field.assign(name.data, name.size);
                else state.field = "options";
                state.conflict = reason == NX_OPTION_CONFLICT;
            } catch (...) {}
        }
    };

    struct Projection {
        std::unique_ptr<nx_option_node[]> nodes;
        std::unique_ptr<nx_option_value[]> arguments;
        std::unique_ptr<nx_option_property[]> properties;

        auto value(State& state, std::string_view name, glaze::KdlValue const& input) -> nx_option_value {
            nx_option_value result{.kind = NX_OPTION_NULL, .tag = tag(input.tag), .file = NX_OPTION_NO_FILE};
            std::visit([&](auto const& data) {
                using T = std::remove_cvref_t<decltype(data)>;
                if constexpr (std::same_as<T, std::string>) {
                    result.kind = NX_OPTION_STRING;
                    result.text = text(data);
                    if (config::kdl::plugin_file_field(name)) result.file = state.add(data, false);
                } else if constexpr (std::same_as<T, std::uint64_t>) {
                    result.kind = NX_OPTION_UINT;
                    result.u64 = data;
                } else if constexpr (std::same_as<T, std::int64_t>) {
                    result.kind = NX_OPTION_INT;
                    result.i64 = data;
                } else if constexpr (std::same_as<T, bool>) {
                    result.kind = NX_OPTION_BOOL;
                    result.boolean = data;
                } else if constexpr (std::same_as<T, double>) {
                    result.kind = NX_OPTION_FLOAT;
                    result.real = data;
                } else if constexpr (!std::same_as<T, std::monostate>) {
                    result.kind = NX_OPTION_NUMBER;
                    result.text = text(data.text);
                }
            }, input.data);
            return result;
        }

        auto project(State& state, Layout& used, Nodes list) -> nx_option_node const* {
            if (list.empty()) return nullptr;
            auto* first = nodes.get() + used.nodes;
            used.nodes += list.size();
            auto* current = first;
            for (auto const& input : list) {
                auto* args = input.arguments.empty() ? nullptr : arguments.get() + used.arguments;
                auto* props = input.properties.empty() ? nullptr : properties.get() + used.properties;
                for (auto const& arg : input.arguments)
                    arguments[used.arguments++] = value(state, input.name, arg);
                for (auto const& [key, prop] : input.properties)
                    properties[used.properties++] = {text(key), value(state, key, prop)};
                *current++ = {text(input.name), tag(input.tag), args, input.arguments.size(),
                              props, input.properties.size(), project(state, used, input.children),
                              input.children.size()};
            }
            return first;
        }
    };
}

export namespace relay::plugin {
    // Pin the immutable block through the synchronous factory call. File
    // contents, callbacks and mutable diagnostics belong to this call only.
    class Options final {
        options_detail::State state_;
        options_detail::Projection arrays_;
        config::kdl::OptionBlock block_;
        nx_option_value scalar_;
        nx_option_node single_;

        auto reset() noexcept -> void {
            state_.nodes = nullptr;
            state_.count = 0;
            state_.passwords = nullptr;
            state_.server_host = {};
            state_.server_port = 0;
            state_.source.count = 0;
            state_.files.clear();
            state_.field.clear();
            state_.conflict = false;
            arrays_ = {};
            block_ = {};
        }

        auto project(config::kdl::OptionBlock const& block) -> std::expected<void, std::string> {
            auto nodes = block.nodes();
            auto size = block.layout();
            if (size.too_deep) return std::unexpected("plugin options nesting is too deep");
            arrays_ = {options_detail::array<nx_option_node>(size.nodes),
                       options_detail::array<nx_option_value>(size.arguments),
                       options_detail::array<nx_option_property>(size.properties)};
            options_detail::Layout used;
            state_.nodes = arrays_.project(state_, used, nodes);
            state_.count = nodes.size();
            return {};
        }

    public:
        Options() = default;
        Options(Options const&) = delete;
        auto operator=(Options const&) -> Options& = delete;

        auto assign(config::kdl::OptionBlock const& block) -> std::expected<void, std::string> {
            reset();
            block_ = block;
            state_.files.reserve(block_.files().size());
            return project(block_);
        }

        auto assign(std::span<nx_option_node const> nodes) noexcept -> std::expected<void, std::string> {
            reset();
            state_.nodes = nodes.data();
            state_.count = nodes.size();
            return {};
        }

        // The calling factory owns the string for the synchronous invocation.
        auto assign_scalar(std::string_view input) noexcept -> void {
            reset();
            if (input.empty()) return;
            scalar_ = {.kind = NX_OPTION_STRING, .file = NX_OPTION_NO_FILE, .text = options_detail::text(input)};
            single_ = {.arguments = &scalar_, .argument_count = 1};
            state_.nodes = &single_;
            state_.count = 1;
        }

        auto assign(config::PluginSpec const& spec) -> std::expected<void, std::string> {
            if (spec.structured_options) {
                if (spec.options.empty()) return assign(spec.structured_options);
                reset();
                return std::unexpected(config::PluginSpec::mixed_options_error);
            }
            assign_scalar(spec.options);
            return {};
        }

        auto assign(config::PluginSpec const& spec, auto const* server) -> std::expected<void, std::string> {
            if (auto result = assign(spec); !result) return result;
            if (server) {
                state_.server_host = options_detail::text(server->host);
                state_.server_port = server->port;
            }
            return {};
        }

        // Add explicit file assignments after assign(). Digest-only sources
        // cannot grant raw or sidecar access. Paths are borrowed by the host.
        auto reserve_files(std::size_t n) -> void { state_.files.reserve(n); }
        auto add_password(std::string_view path) -> std::size_t { return state_.add(path, true); }
        auto add_file(std::string_view path) -> std::size_t { return state_.add(path, false); }
        auto passwords(nx_passwords_v1 const* source) noexcept -> void { state_.passwords = source; }

        [[nodiscard]] auto get() const noexcept -> nx_options_v1 const* { return &state_; }
        [[nodiscard]] auto error() const -> std::string {
            if (state_.conflict)
                return state_.field + " shared credential policy mismatch, restart required";
            return state_.field;
        }
    };
}
