export module platform.resolved_client;
import std;
import platform.dbus_wire;
import platform.resolved_bus;
import platform.resolved_types;
import platform.resolved_codec;

export namespace platform::resolved {
    template<class Hooks = NoHooks> class Client {
        Bus<Hooks> bus_;
        std::array<char, 64> owner_{};
        std::array<char, 128> path_{};
        int index_ = 0;
        enum class Owner { unbound, active, missing, replaced, invalid };
        Owner state_ = Owner::unbound;
        bool dirty_ = false;

        static constexpr char manager[] = "/org/freedesktop/resolve1";
        static constexpr char manager_interface[] = "org.freedesktop.resolve1.Manager";
        static constexpr char link_interface[] = "org.freedesktop.resolve1.Link";

        static auto on_owner_changed(Message const& message, void* userdata) noexcept -> void {
            auto& self = *static_cast<Client*>(userdata);
            if (self.state_ == Owner::invalid) return;
            std::string_view name, before, after;
            auto r = message.reader();
            if (message.signature() != "sss" || !r.read_string(name) || !r.read_string(before) ||
                !r.read_string(after) || !r.at_end()) {
                self.state_ = Owner::invalid;
                return;
            }
            // GetNameOwner is ordered after AddMatch on this connection. Its
            // reply supersedes any changes delivered before the initial pin.
            if (name != "org.freedesktop.resolve1" || self.state_ == Owner::unbound) return;
            if (before != std::string_view(self.owner_.data()) || before == after ||
                (!after.empty() && !after.starts_with(':')) || !codec::text(after, self.owner_)) {
                self.state_ = Owner::invalid;
                return;
            }
            self.state_ = after.empty() ? Owner::missing : Owner::replaced;
        }

        static auto changed(Message const& message, void* userdata) noexcept -> void {
            auto& self = *static_cast<Client*>(userdata);
            if (message.sender() == std::string_view(self.owner_.data())) self.dirty_ = true;
        }

        template<bool ObserveCancellation = true>
        auto invoke(Request const& request, Clock::time_point deadline) -> std::expected<Message, Failure> {
            if (revoked()) return fail(Error::ownership);
            auto reply = bus_.template call<ObserveCancellation>(request, deadline);
            if (!reply) return std::unexpected(reply.error());
            if (revoked() || reply->sender() != std::string_view(owner_.data())) {
                return fail(Error::ownership, 0, true);
            }
            return *reply;
        }

        auto setting(char const* member) -> std::expected<Request, Failure> {
            if (!index_ || revoked()) return fail(revoked() ? Error::ownership : Error::state);
            auto request = bus_.message(owner_.data(), manager, manager_interface, member);
            if (!request) return std::unexpected(request.error());
            if (!request->append_i32(index_)) return fail(Error::capacity);
            return *request;
        }

        auto add_match(std::string_view rule, Clock::time_point deadline) -> std::expected<void, Failure> {
            auto request = bus_.message("org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "AddMatch");
            if (!request) return std::unexpected(request.error());
            if (!request->append_string(rule)) return fail(Error::capacity);
            auto reply = bus_.call(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            if (!reply->signature().empty()) return fail(Error::protocol);
            return {};
        }

      public:
        Client() = default;
        ~Client() { close(); }
        Client(Client const&) = delete;
        auto operator=(Client const&) -> Client& = delete;
        Client(Client&&) = delete;
        auto operator=(Client&&) -> Client& = delete;

        auto close() noexcept -> void {
            bus_.close();
            index_ = 0;
            owner_.fill(0);
            path_.fill(0);
            state_ = Owner::unbound;
            dirty_ = false;
        }

        auto set_stop_token(std::stop_token stop) noexcept -> void { bus_.set_stop_token(std::move(stop)); }
        [[nodiscard]] auto native_handle() const noexcept -> int { return bus_.native_handle(); }
        [[nodiscard]] auto revoked() const noexcept -> bool { return state_ != Owner::active; }
        [[nodiscard]] auto missing() const noexcept -> bool { return state_ == Owner::missing; }
        [[nodiscard]] auto owner_changed() const noexcept -> bool {
            return state_ == Owner::missing || state_ == Owner::replaced;
        }
        [[nodiscard]] auto dirty() const noexcept -> bool { return dirty_; }
        auto mark_clean() noexcept -> void { dirty_ = false; }

        [[nodiscard]] auto open(int index, Clock::time_point deadline) -> std::expected<void, Failure> {
            if (index_ || index <= 0) return fail(Error::state);
            index_ = index;
            auto abort = [&](Failure error) -> std::expected<void, Failure> {
                close();
                return std::unexpected(error);
            };
            auto connected = bus_.open(deadline);
            if (!connected) return abort(connected.error());
            {
                SignalFilter owner_filter{};
                if (!Request::copy_text("org.freedesktop.DBus", owner_filter.sender) ||
                    !Request::copy_text("/org/freedesktop/DBus", owner_filter.path) ||
                    !Request::copy_text("org.freedesktop.DBus", owner_filter.interface) ||
                    !Request::copy_text("NameOwnerChanged", owner_filter.member) ||
                    !bus_.add_watch(owner_filter, on_owner_changed, this)) {
                    return abort(Failure{Error::capacity});
                }
                SignalFilter prop_filter{};
                if (!Request::copy_text("/org/freedesktop/resolve1", prop_filter.path) ||
                    !Request::copy_text("org.freedesktop.DBus.Properties", prop_filter.interface) ||
                    !Request::copy_text("PropertiesChanged", prop_filter.member) ||
                    !bus_.add_watch(prop_filter, changed, this)) {
                    return abort(Failure{Error::capacity});
                }
            }
            auto watched = add_match(
                "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',"
                "member='NameOwnerChanged',arg0='org.freedesktop.resolve1'", deadline);
            if (!watched) return abort(watched.error());
            // Keep both rules for the lifetime of the bus connection. The
            // property callback still authenticates the pinned unique sender.
            watched = add_match(
                "type='signal',sender='org.freedesktop.resolve1',path='/org/freedesktop/resolve1',"
                "interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'", deadline);
            if (!watched) return abort(watched.error());
            auto request = bus_.message("org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "GetNameOwner");
            if (!request) return abort(request.error());
            if (!request->append_string("org.freedesktop.resolve1")) return abort(Failure{Error::capacity});
            auto reply = bus_.call(*request, deadline);
            if (state_ == Owner::invalid) return abort(Failure{Error::protocol});
            if (!reply) {
                if (reply.error().code != Error::remote || reply.error().system != std::errc::host_unreachable)
                    return abort(reply.error());
                state_ = Owner::missing;
                return {};
            }
            std::string_view owner;
            auto r = reply->reader();
            if (reply->sender() != "org.freedesktop.DBus" || reply->signature() != "s" ||
                !r.read_string(owner) || !r.at_end() || !owner.starts_with(':') || !codec::text(owner, owner_))
                return abort(Failure{Error::protocol});
            state_ = Owner::active;
            return {};
        }

        // A newly started resolved may announce its name before importing
        // the TUN device. The asynchronous monitor schedules any next attempt.
        [[nodiscard]] auto find_link(Clock::time_point deadline) -> std::expected<bool, Failure> {
            if (state_ == Owner::replaced) state_ = Owner::active;
            path_.fill(0);
            auto request = setting("GetLink");
            if (!request) return std::unexpected(request.error());
            auto reply = invoke(*request, deadline);
            if (!reply) {
                auto const& error = reply.error();
                if (error.code == Error::remote &&
                    (error.system == std::errc::no_such_device_or_address || error.system == std::errc::no_such_device))
                    return false;
                return std::unexpected(error);
            }
            std::string_view link_path;
            auto r = reply->reader();
            if (reply->signature() != "o" || !r.read_object_path(link_path) || !r.at_end() ||
                !codec::text(link_path, path_) || !link_path.starts_with("/org/freedesktop/resolve1/link/"))
                return fail(Error::protocol);
            return true;
        }

        template<bool ObserveCancellation = true>
        [[nodiscard]] auto snapshot(Clock::time_point deadline) -> std::expected<Snapshot, Failure> {
            if (!index_ || revoked()) return fail(revoked() ? Error::ownership : Error::state);
            auto request = bus_.message(owner_.data(), path_.data(), "org.freedesktop.DBus.Properties", "GetAll");
            if (!request) return std::unexpected(request.error());
            if (!request->append_string(link_interface)) return fail(Error::capacity);
            auto reply = invoke<ObserveCancellation>(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            return codec::snapshot(*reply);
        }

        template<bool ObserveCancellation = true>
        [[nodiscard]] auto competing_domains(Clock::time_point deadline) -> std::expected<bool, Failure> {
            if (!index_ || revoked()) return fail(revoked() ? Error::ownership : Error::state);
            auto request = bus_.message(owner_.data(), manager, "org.freedesktop.DBus.Properties", "Get");
            if (!request) return std::unexpected(request.error());
            if (!request->append_string(manager_interface) || !request->append_string("Domains")) {
                return fail(Error::capacity);
            }
            auto reply = invoke<ObserveCancellation>(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            return codec::competing_domains(*reply, index_);
        }

        template<bool ObserveCancellation = true>
        [[nodiscard]] auto set_servers(Snapshot const& desired, Clock::time_point deadline)
            -> std::expected<void, Failure> {
            auto request = setting("SetLinkDNSEx");
            if (!request) return std::unexpected(request.error());
            auto appended = codec::append_servers(*request, desired);
            if (!appended) return appended;
            auto reply = invoke<ObserveCancellation>(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            if (!reply->signature().empty()) return fail(Error::protocol, 0, true);
            return {};
        }

        template<bool ObserveCancellation = true>
        [[nodiscard]] auto set_domains(Snapshot const& desired, Clock::time_point deadline)
            -> std::expected<void, Failure> {
            auto request = setting("SetLinkDomains");
            if (!request) return std::unexpected(request.error());
            auto appended = codec::append_domains(*request, desired);
            if (!appended) return appended;
            auto reply = invoke<ObserveCancellation>(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            if (!reply->signature().empty()) return fail(Error::protocol, 0, true);
            return {};
        }

        template<bool ObserveCancellation = true>
        [[nodiscard]] auto set_dns_over_tls(std::string_view mode, Clock::time_point deadline)
            -> std::expected<void, Failure> {
            auto request = setting("SetLinkDNSOverTLS");
            if (!request) return std::unexpected(request.error());
            if (!request->append_string(mode)) return fail(Error::capacity);
            auto reply = invoke<ObserveCancellation>(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            if (!reply->signature().empty()) return fail(Error::protocol, 0, true);
            return {};
        }

        template<bool ObserveCancellation = true>
        [[nodiscard]] auto flush_caches(Clock::time_point deadline) -> std::expected<void, Failure> {
            if (!index_ || revoked()) return fail(revoked() ? Error::ownership : Error::state);
            auto request = bus_.message(owner_.data(), manager, manager_interface, "FlushCaches");
            if (!request) return std::unexpected(request.error());
            auto reply = invoke<ObserveCancellation>(*request, deadline);
            if (!reply) return std::unexpected(reply.error());
            if (!reply->signature().empty()) return fail(Error::protocol, 0, true);
            return {};
        }

        [[nodiscard]] auto process(Clock::time_point deadline) -> std::expected<bool, Failure> {
            return bus_.process(deadline);
        }
    };
}
