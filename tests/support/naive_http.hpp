#pragma once

namespace naive_test {
    inline auto text(std::string_view value) noexcept -> nx_http_text {
        return {value.data(), value.size()};
    }
    inline auto view(nx_http_text value) noexcept -> std::string_view {
        return value.size ? std::string_view{value.data, value.size} : std::string_view{};
    }

    struct TempCertDir {
        std::filesystem::path dir;
        std::string cert_file;
        std::string key_file;
        TempCertDir(std::filesystem::path d, std::string c, std::string k)
            : dir(std::move(d)), cert_file(std::move(c)), key_file(std::move(k)) {}
        TempCertDir(TempCertDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert_file(std::move(o.cert_file)), key_file(std::move(o.key_file)) {}
        TempCertDir& operator=(TempCertDir&&) = delete;
        ~TempCertDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    inline auto make_temp_cert() -> std::optional<TempCertDir> {
        auto dir = std::filesystem::temp_directory_path() /
                   ("nexus-b151-unit-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempCertDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string()};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            out.key_file, out.cert_file);
        if (std::system(cmd.c_str()) != 0) return std::nullopt;
        return out;
    }

    inline auto read_bytes(std::string const& path) -> std::vector<std::uint8_t> {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    class Credentials {
        std::filesystem::path path_;
    public:
        Credentials() {
            auto dir = std::filesystem::temp_directory_path() /
                std::format("nexus-auth-{}", std::chrono::steady_clock::now().time_since_epoch().count());
            if (!std::filesystem::create_directory(dir)) throw std::runtime_error("cannot create credential directory");
            path_ = std::move(dir);
        }
        Credentials(Credentials const&) = delete;
        auto operator=(Credentials const&) -> Credentials& = delete;
        ~Credentials() {
            std::error_code ec;
            std::filesystem::remove_all(path_, ec);
        }
        auto write(this Credentials const& self, std::string_view name, std::string_view value) -> std::string {
            auto path = (self.path_ / name).generic_string();
            auto result = rulefile::publish_new_file(path, value);
            if (!result) throw std::runtime_error(result.error());
            return path;
        }
    };

    struct Binding {
        nx_http_stream_v1 const& api;
        nx_http_config const& config;
        nx_http_plan const& plan;
        void const* instance;
    };

    // Run assertions inside the synchronous prepare call. The same public
    // factory receives the real host's credential index and KDL projection.
    // No callback, password or principal outlives its binding.
    class Probe {
        struct Callback {
            void* context;
            void (*invoke)(void*, Binding);
        };
        static inline thread_local Callback callback_{};

        static auto factory() -> nx_http_stream_v1 const* {
            auto entry = relay::module_descriptor("naive", NX_INBOUND | NX_OUTBOUND);
            return entry ? nx_protocol_http_stream(*entry) : nullptr;
        }

        static auto prepare(nx_host_v1 const* host, nx_http_config const* config,
                            nx_http_plan* plan, void** instance) noexcept -> int {
            auto* api = factory();
            if (!api || !callback_.invoke) return -1;
            auto rc = api->prepare(host, config, plan, instance);
            if (rc == NX_READY && *instance) callback_.invoke(callback_.context, {*api, *config, *plan, *instance});
            return rc;
        }

        static auto install() -> bool {
            auto* api = factory();
            if (!nx_http_stream_valid(api, NX_INBOUND) || !nx_http_stream_valid(api, NX_OUTBOUND)) return false;
            static auto const wrapper = [api] {
                auto result = *api;
                result.prepare = prepare;
                return result;
            }();
            static constexpr nx_extension extension{NX_HTTP_STREAM_EXTENSION, &wrapper};
            static constexpr nx_protocol_v4 probe{
                .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
                .capabilities = NX_INBOUND | NX_OUTBOUND | NX_KDL_OPTIONS,
                .extensions = &extension, .extension_count = 1, .name = "test-naive-http"
            };
            static bool const installed = relay::register_module(&probe);
            return installed;
        }
    public:
        template<class Config, class F>
        static auto run(Config cfg, F fn) -> std::expected<void, std::string> {
            if (!install()) return std::unexpected("HTTP stream plugin unavailable");
            if (!cfg.plugin || cfg.plugin->library != "builtin:naive")
                return std::unexpected("missing Naive HTTP plugin binding");
            cfg.plugin->library = "builtin:test-naive-http";
            bool reached = false;
            auto check = [&](Binding binding) { reached = true; fn(binding); };
            auto invoke = +[](void* ptr, Binding b) { (*static_cast<decltype(check)*>(ptr))(b); };
            struct Reset {
                Callback saved;
                ~Reset() { callback_ = saved; }
            } reset{std::exchange(callback_, Callback{&check, invoke})};
            auto bound = [&] {
                if constexpr (std::same_as<Config, config::HttpInbound>) return relay::validate_http_stream(cfg);
                else {
                    relay::plugin::ConfigurationBatch batch;
                    return relay::validate_tcp_proxy(cfg, true, batch);
                }
            }();
            if (bound && !reached) return std::unexpected("host did not invoke HTTP prepare");
            return bound;
        }
    };

    struct Stream {
        Binding binding;
        nx_http_session state{};
        std::vector<nx_http_field> fields;
        std::vector<char> scratch;
        nx_http_output out{};

        explicit Stream(Binding b) : binding(b), fields(b.plan.fields), scratch(b.plan.bytes) {}
        Stream(Stream const&) = delete;
        auto operator=(Stream const&) -> Stream& = delete;
        ~Stream() { if (binding.api.close) binding.api.close(binding.instance, &state); }

        [[nodiscard]] auto step(this Stream& self, std::uint32_t event, nx_http_message const* message = nullptr,
                                bool ordered = false) -> int {
            self.out = {.fields = self.fields.data(), .storage = self.scratch.data()};
            return self.binding.api.step(self.binding.instance, &self.state, event, ordered, message, &self.out);
        }
        [[nodiscard]] auto field(this Stream const& self, std::string_view name) -> std::string_view {
            auto const& message = self.out.message;
            for (auto const& h : std::span(message.headers, message.count))
                if (view(h.name) == name) return view(h.value);
            return {};
        }
    };

    inline auto basic(std::string const& pair) -> std::string {
        return "Basic " + encoding::encode_base64({reinterpret_cast<std::uint8_t const*>(pair.data()), pair.size()});
    }

    inline auto admitted(Binding server, std::string_view header, std::string_view expected) -> bool {
        nx_http_field auth{text("proxy-authorization"), text(header)};
        nx_http_message request{.method = text("CONNECT"), .authority = text("example.com:443"),
                                .headers = &auth, .count = 1, .version = 2, .secure = 1};
        Stream stream(server);
        auto action = stream.step(NX_HTTP_START, &request);
        if (expected.empty()) return action == NX_HTTP_LOCAL && !stream.out.principal.size && !stream.out.destination.size;
        return action == NX_HTTP_ADMIT && view(stream.out.principal) == expected &&
               view(stream.out.destination) == "example.com:443";
    }
}
