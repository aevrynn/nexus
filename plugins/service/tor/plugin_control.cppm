export module plugin.tor.control;
import std;

export namespace tor::control {
    inline constexpr std::size_t max_reply = 16384;

    enum class Operation { query, refresh };
    enum class Error { inactive, key, state, empty, incomplete, malformed, authentication, rejected };
    enum class Field { host, port, password, cookie, options };

    inline constexpr std::array<std::string_view, 5> field_names{
        "control-host", "control-port", "control-password-file", "control-cookie-file", "options"
    };

    [[nodiscard]] inline auto name(Field field) noexcept -> char const* {
        return field_names[std::to_underlying(field)].data();
    }

    struct Failure {
        Error reason;
        std::uint32_t code{};
    };

    [[nodiscard]] inline auto diagnostic(Error error) noexcept -> char const* {
        switch (error) {
        case Error::inactive: return "Tor control service is inactive";
        case Error::key: return "invalid Tor ControlPort GETINFO key";
        case Error::state: return "invalid Tor control exchange state";
        case Error::empty: return "empty Tor ControlPort reply";
        case Error::incomplete: return "incomplete Tor ControlPort reply";
        case Error::malformed: return "malformed Tor ControlPort reply line";
        case Error::authentication: return "Tor control AUTHENTICATE rejected";
        case Error::rejected: return "Tor control command rejected";
        }
        std::unreachable();
    }

    struct Settings {
        std::string_view host = "127.0.0.1";
        std::uint16_t port = 9051;
        std::string_view password;
        std::string_view cookie;

        [[nodiscard]] auto validate(this Settings const& self) noexcept -> std::expected<void, Field> {
            if (self.host.empty() || self.host.size() > std::string{}.max_size() || self.host.contains('\0') ||
                self.host.find_first_of("\r\n") != self.host.npos) return std::unexpected(Field::host);
            if (!self.port) return std::unexpected(Field::port);
            auto limit = (std::string{}.max_size() - 32) / 2;
            if (!self.cookie.empty() && (self.cookie.size() != 32 || !self.password.empty()))
                return std::unexpected(Field::cookie);
            if (self.password.size() > limit || self.password.contains('\0') ||
                self.password.find_first_of("\r\n") != self.password.npos)
                return std::unexpected(Field::password);
            return {};
        }
    };

    class Service {
        std::string host_;
        std::uint16_t port_;
        std::string authentication_;
        std::atomic_bool active_{};

    public:
        explicit Service(Settings const& settings) : host_(settings.host), port_(settings.port) {
            constexpr std::string_view prefix = "AUTHENTICATE";
            // Reserve once before filling. No previous allocation with an
            // unescaped password can be left behind by a string reallocation.
            auto quoted = settings.cookie.empty() && !settings.password.empty();
            auto secret = settings.cookie.empty() ? settings.password : settings.cookie;
            auto escape = [](char c) { return c == '"' || c == '\\'; };
            auto extra = quoted ? 2 + std::ranges::count_if(secret, escape) : secret.size();
            authentication_.reserve(prefix.size() + 3 + secret.size() + extra);
            authentication_.append(prefix);
            if (!secret.empty()) authentication_.push_back(' ');
            if (quoted) {
                authentication_.push_back('"');
                for (char c : secret) {
                    if (escape(c)) authentication_.push_back('\\');
                    authentication_.push_back(c);
                }
                authentication_.push_back('"');
            } else {
                constexpr std::string_view hex = "0123456789abcdef";
                for (unsigned char byte : secret) {
                    authentication_.push_back(hex[byte >> 4]);
                    authentication_.push_back(hex[byte & 15]);
                }
            }
            authentication_.append("\r\n");
        }

        Service(Service const&) = delete;
        auto operator=(Service const&) -> Service& = delete;

        ~Service() {
            for (auto& c : std::span<volatile char>{authentication_.data(), authentication_.size()}) c = 0;
        }

        [[nodiscard]] auto start(this Service& self) noexcept -> bool {
            return !self.active_.exchange(true, std::memory_order_acq_rel);
        }
        auto stop(this Service& self) noexcept -> void { self.active_.store(false, std::memory_order_release); }
        [[nodiscard]] auto active(this Service const& self) noexcept -> bool {
            return self.active_.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto host(this Service const& self) noexcept -> std::string_view { return self.host_; }
        [[nodiscard]] auto port(this Service const& self) noexcept -> std::uint16_t { return self.port_; }
        [[nodiscard]] auto login(this Service const& self) noexcept -> std::string_view { return self.authentication_; }
    };

    struct Status {
        std::uint32_t code{};
        std::optional<std::uint32_t> progress;
    };

    class Reply {
        std::size_t line_start_{};
        std::size_t scanned_{};
        bool data_block_{};
        std::optional<std::uint32_t> progress_;

        auto progress(this Reply& self, std::string_view text) noexcept -> void {
            constexpr std::string_view field = "PROGRESS=";
            for (;;) {
                auto pos = text.find(field);
                if (pos == text.npos) return;
                text.remove_prefix(pos + field.size());
                if (text.empty() || text.front() < '0' || text.front() > '9') continue;
                std::uint32_t value;
                auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
                if (parsed.ec == std::errc{} && value <= 100) self.progress_ = value;
                return;
            }
        }

    public:
        // Keep offsets only. The host may grow or move the accumulated prefix
        // between calls. Each fragment is scanned for a line ending just once.
        [[nodiscard]] auto feed(this Reply& self, std::string_view prefix, bool final) noexcept
            -> std::expected<std::optional<Status>, Error> {
            if (prefix.size() < self.scanned_) return std::unexpected(Error::state);
            while (self.line_start_ < prefix.size()) {
                auto end = prefix.find('\n', self.scanned_);
                if (end == prefix.npos && !final) {
                    self.scanned_ = prefix.size();
                    return std::nullopt;
                }
                auto line = prefix.substr(self.line_start_, end - self.line_start_);
                self.line_start_ = self.scanned_ = end == prefix.npos ? prefix.size() : end + 1;
                if (line.ends_with('\r')) line.remove_suffix(1);
                if (self.data_block_) {
                    if (line == ".") self.data_block_ = false;
                    continue;
                }
                if (line.empty()) continue;
                if (line.size() < 4 || (line[3] != ' ' && line[3] != '-' && line[3] != '+'))
                    return std::unexpected(Error::malformed);
                std::uint32_t code;
                auto parsed = std::from_chars(line.data(), line.data() + 3, code);
                if (parsed.ec != std::errc{} || parsed.ptr != line.data() + 3)
                    return std::unexpected(Error::malformed);
                self.data_block_ = line[3] == '+';
                self.progress(line.substr(4));
                if (line[3] == ' ') return Status{code, self.progress_};
            }
            if (!final) return std::nullopt;
            return std::unexpected(prefix.empty() ? Error::empty : Error::incomplete);
        }
    };

    struct Read {};
    using Step = std::variant<Read, std::string_view, Status>;

    class Exchange {
        enum class Phase { initial, login, command, done };
        Service const& service_;
        Operation operation_;
        std::string query_;
        Phase phase_ = Phase::initial;
        Reply reply_;

        [[nodiscard]] auto command(this Exchange const& self) noexcept -> std::string_view {
            if (self.operation_ == Operation::refresh) return "SIGNAL NEWNYM\r\n";
            if (self.query_.empty()) return "GETINFO status/bootstrap-phase\r\n";
            return self.query_;
        }

    public:
        Exchange(Service const& service, Operation operation) : service_(service), operation_(operation) {}

        [[nodiscard]] static auto open(Service const& service, Operation operation, std::string_view key)
            -> std::expected<std::unique_ptr<Exchange>, Error> {
            if (!service.active()) return std::unexpected(Error::inactive);
            if (!key.empty() && (operation != Operation::query || key.size() > std::string{}.max_size() - 10 ||
                                 key.find_first_of(" \r\n") != key.npos || key.contains('\0')))
                return std::unexpected(Error::key);
            auto exchange = std::make_unique<Exchange>(service, operation);
            if (!key.empty()) {
                exchange->query_.reserve(10 + key.size());
                exchange->query_.append("GETINFO ").append(key).append("\r\n");
            }
            return exchange;
        }

        [[nodiscard]] auto advance(this Exchange& self, std::string_view prefix, bool eof) noexcept
            -> std::expected<Step, Failure> {
            if (self.phase_ == Phase::initial) {
                if (!prefix.empty() || eof) return std::unexpected(Failure{Error::state});
                self.phase_ = Phase::login;
                return self.service_.login();
            }
            if (self.phase_ == Phase::done) return std::unexpected(Failure{Error::state});
            auto parsed = self.reply_.feed(prefix, eof || prefix.size() == max_reply);
            if (!parsed) return std::unexpected(Failure{parsed.error()});
            if (!*parsed) return Read{};

            auto status = **parsed;
            auto phase = std::exchange(self.phase_, Phase::done);
            if (status.code < 200 || status.code >= 300)
                return std::unexpected(Failure{phase == Phase::login ? Error::authentication : Error::rejected,
                                               status.code});
            if (phase == Phase::command) return status;
            self.reply_ = {};
            self.phase_ = Phase::command;
            return self.command();
        }
    };
}
