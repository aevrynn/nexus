// One executor owns the live connection and its replacement. A pending
// protection request owns only the candidate socket, never the active path.
export module net.udp_rebind;

import std;
import capy;
import corosio;
import functional;
import net.udp_connect;
import platform.socket_options;

export namespace net {
    class UdpRebind {
        using Callback = functional::move_only_function<void(corosio::udp_socket*)>;
        struct Attempt {
            UdpRebind* owner;
            std::stop_source stop;
            corosio::udp_socket candidate;
            Callback complete;

            Attempt(UdpRebind& parent, corosio::io_context& context, Callback fn)
                : owner(&parent), candidate(context), complete(std::move(fn)) {}
            auto finish(bool ready) -> void {
                // Both completion and revocation detach the owner before
                // calling out. A superseded acknowledgement has no effect.
                if (auto* parent = std::exchange(owner, nullptr)) {
                    parent->pending_.reset();
                    complete(ready ? &candidate : nullptr);
                }
            }
        };
        std::shared_ptr<Attempt> pending_;

        auto schedule(corosio::io_context& context, corosio::endpoint peer, platform::SocketBinding const& binding,
                      platform::SocketDeadline deadline, Callback complete) -> void {
            auto attempt = std::make_shared<Attempt>(*this, context, std::move(complete));
            pending_ = attempt;
            try {
                capy::run_async(context.get_executor(), attempt->stop.get_token(),
                    [attempt](std::error_code ec) { attempt->finish(!ec); },
                    [attempt](std::exception_ptr) { attempt->finish(false); })(
                        prepare_protected_udp(attempt->candidate, peer, binding, deadline));
            } catch (...) {
                cancel();
                throw;
            }
        }

    public:
        UdpRebind() = default;
        UdpRebind(UdpRebind const&) = delete;
        ~UdpRebind() { cancel(); }

        auto cancel() noexcept -> void {
            if (auto current = std::move(pending_)) {
                current->owner = nullptr;
                current->stop.request_stop();
            }
        }

        // Ordinary migration commits synchronously. A protected migration
        // returns after admission and commits only after a successful ACK.
        template<class Socket, class Driver, class Switch>
        auto migrate(corosio::io_context& context, Socket& socket, Driver& driver, corosio::endpoint& local,
                     corosio::endpoint peer, platform::SocketBinding const* binding, platform::SocketDeadline deadline,
                     Switch switch_path) -> std::expected<void, std::string> {
            cancel();
            if constexpr (std::same_as<Socket, corosio::udp_socket> ||
                          requires(corosio::udp_socket&& candidate) { socket.commit_physical(std::move(candidate)); }) {
                auto commit = [&socket, &driver, &local, switch_path](corosio::udp_socket& fresh) -> bool {
                    if (!driver.running()) return false;
                    auto endpoint = fresh.local_endpoint();
                    if (!switch_path(endpoint)) return false;
                    if constexpr (std::same_as<Socket, corosio::udp_socket>) socket = std::move(fresh);
                    else socket.commit_physical(std::move(fresh));
                    local = endpoint;
                    driver.notify_rebind();
                    return true;
                };
                if (binding && !binding->protect_path.empty()) {
                    try {
                        schedule(context, peer, *binding, deadline, [commit, &driver](corosio::udp_socket* fresh) {
                            if (!fresh || !commit(*fresh)) driver.cancel();
                        });
                    } catch (...) { return std::unexpected("cannot schedule UDP socket protection"); }
                    return {};
                }
                corosio::udp_socket fresh(context);
                if (auto ec = prepare_udp_socket(fresh, peer, binding, deadline)) return std::unexpected(ec.message());
                if (!commit(fresh)) return std::unexpected("QUIC path migration rejected");
                return {};
            } else {
                return std::unexpected("transport does not support physical socket migration");
            }
        }
    };
}
