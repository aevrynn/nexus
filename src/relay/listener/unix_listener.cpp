module;
#include <cerrno>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

module relay;
import std;
import net.datagram_frame;
import rules;
import net.stream_relay;
import platform.unix_socket;
import proxy.v5;
import capy;
import corosio;
import :platform;

namespace relay {
    namespace {
        namespace unix_stream=platform::unix_stream;

        auto open_local(io::local_stream_socket& destination,io::io_context&,
            std::string_view path,Clock::time_point deadline) -> capy::task<bool> {
            if (!unix_stream::address(path)) co_return false;
            std::string wire(path);
            if (wire.front() == '@') wire[0] = '\0';
            auto [ep_ec, ep] = io::make_local_endpoint(wire);
            if (ep_ec) co_return false;
            destination.open();
            auto [ec] = co_await io::timeout(destination.connect(ep), deadline);
            if (!ec) co_return true;
            destination.close();
            co_return false;
        }

        template<class Source,class Destination>
        struct LocalTransfer {
            Source& source;
            Destination& destination;
            Session& session;
            bool upstream;
            static constexpr bool socket_input=true,socket_output=true,locked_output=false;
            auto start() const -> bool {return !session.closed;}
            auto input_fd() const noexcept -> int {
                if constexpr (requires { { source.native_handle() } -> std::convertible_to<int>; })
                    return static_cast<int>(source.native_handle());
                else return -1;
            }
            auto output_fd() const noexcept -> int {
                if constexpr (requires { { destination.native_handle() } -> std::convertible_to<int>; })
                    return static_cast<int>(destination.native_handle());
                else return -1;
            }
            auto read(std::span<std::uint8_t> bytes) {return source.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));}
            auto write(std::span<std::uint8_t const> bytes) {return destination.write_some(capy::const_buffer(bytes.data(),bytes.size()));}
            auto eof(std::error_code const& error,std::size_t size) const -> bool {return error==capy::cond::eof || (!error && !size);}
            auto invalid_read(std::error_code const& error,std::size_t size,std::size_t space) const -> bool {return error || size>space;}
            auto invalid_write(std::error_code const& error,std::size_t size,std::size_t space) const -> bool {
                return error || !size || size>space;
            }
            auto close_now() const -> bool {return !destination.shutdown(io::shutdown_send);}
            auto after_read() const -> void {session.touched=Clock::now();}
            auto after_write() const -> void {session.touched=Clock::now();}
            auto delivered(std::size_t size) const -> void {session.traffic_delivery()(upstream,size);}
            auto read_failed() const noexcept -> void {session.close();}
            auto write_failed() const noexcept -> void {session.close();}
        };

        template<class Source,class Target>
        auto local_direction(Source& source,Target& target,Session& session,bool upstream) -> capy::task<capy::results<>> {
            try {
                if (!co_await net::stream_relay::transfer(LocalTransfer{source,target,session,upstream})) session.close();
            } catch (...) {
                session.close();
                throw;
            }
            co_return capy::results<>{};
        }

        template<class Source,class Target>
        auto local_relay(Source& source,Target& target,Session& session) -> capy::task<> {
            std::stop_callback cancel(session.stop.get_token(),[&]() noexcept {source.cancel();target.cancel();});
            session.relaying=true;
            (void)co_await capy::when_all(local_direction(source,target,session,true),local_direction(target,source,session,false));
        }

        struct FinishLocal {
            Session& session;
            ~FinishLocal() { session.close();session.done=true; }
        };

        auto serve_local(std::unique_ptr<Session> session,io::local_stream_socket source,io::io_context& context,
            rules::RouteProgram const& policy,net::ProxyAddress const* tcp,std::string_view target) -> capy::task<> {
            FinishLocal finish{*session};
            session->begin_traffic(TrafficProtocol::fixed_tcp,tcp ? tcp->port : 0);
            if (target.empty()) {
                if (co_await dial_destination(*session,context,policy,*tcp,session->handshake_deadline)) co_return;
                if (session->tunnel) {
                    std::stop_callback cancel(session->stop.get_token(),[&]() noexcept { source.cancel(); session->tunnel->cancel(); });
                    session->relaying=true;
                    auto up=[&]() -> capy::task<capy::results<>> {
                        std::array<std::uint8_t,16384> buf{};
                        while (!session->closed) {
                            auto [ec,n]=co_await source.read_some(capy::mutable_buffer(buf.data(),buf.size()));
                            if (ec) {
                                if (ec==capy::cond::eof) (void)co_await session->tunnel->close_output();
                                else session->close();
                                break;
                            }
                            if (!n) { (void)co_await session->tunnel->close_output(); break; }
                            if (!co_await session->tunnel->send(std::span(buf).first(n))) { session->close(); break; }
                            session->touched=Clock::now();
                            session->count_traffic(true,n,true);
                        }
                        co_return capy::results<>{};
                    };
                    auto dn=[&]() -> capy::task<capy::results<>> {
                        std::array<std::uint8_t,16384> buf{};
                        while (!session->closed) {
                            auto n=co_await session->tunnel->read(buf);
                            if (!n) { session->close(); break; }
                            if (!*n) { source.shutdown(io::local_stream_socket::shutdown_send); break; }
                            auto [ec,w]=co_await capy::write(source,capy::const_buffer(buf.data(),*n));
                            if (ec || w!=*n) { session->close(); break; }
                            session->touched=Clock::now();
                            session->count_traffic(false,*n,true);
                        }
                        co_return capy::results<>{};
                    };
                    (void)co_await capy::when_all(up(),dn());
                } else {
                    co_await local_relay(source,session->target,*session);
                }
            } else {
                io::local_stream_socket local(context);
                if (!co_await open_local(local,context,target,session->handshake_deadline)) co_return;
                session->select_traffic_path(ConnectPath::direct);
                co_await local_relay(source,local,*session);
            }
        }
    }

    auto serve_fixed_unix(Session& session,io::io_context& context,std::string_view path) -> capy::task<> {
        FinishLocal finish{session};
        io::local_stream_socket target(context);
        if (!co_await open_local(target,context,path,session.handshake_deadline)) co_return;
        session.begin_traffic(TrafficProtocol::fixed_tcp,0);
        session.select_traffic_path(ConnectPath::direct);
        co_await local_relay(session.client,target,session);
    }

    auto Server::accept_unix() -> capy::task<> {
        struct ExitGuard {
            Server& s;
            ~ExitGuard() noexcept {
                if (s.accepting) { s.running = false; s.accepting = false; s.close_listener(); }
            }
        } exit_guard{*this};
        while (accepting) {
            auto [wait_error]=co_await listener_readiness->wait(io::wait_type::read);
            if (!accepting) co_return;
            if (wait_error) {
                record_failure({FailureKind::accept,wait_error});
                co_return;
            }
            unix_stream::Fd fd=unix_listener_detail::accept_unix_socket(listener_readiness->native_handle());
            if (!fd) {
                int const err = errno;
                if (err==EAGAIN || err==EWOULDBLOCK || err==EINTR || err==ECONNABORTED) continue;
                if (err==EMFILE || err==ENFILE || err==ENOMEM || err==ENOBUFS) {
                    auto [delay_error]=co_await io::delay(std::chrono::milliseconds(10));
                    if (delay_error || !accepting) {
                        if (delay_error && accepting) record_failure({FailureKind::accept,delay_error});
                        co_return;
                    }
                    continue;
                }
                record_failure({FailureKind::accept,unix_stream::error()});
                co_return;
            }
            if (shedding_memory()) continue;
            auto lease=quota.try_acquire();
            if (!lease) continue;
            io::local_stream_socket peer(context);
            if (auto error=peer.assign(fd.get())) {
                record_failure({FailureKind::accept,error});
                co_return;
            }
            (void)fd.release();
            auto session=std::make_unique<Session>(context);
            attach_session(*session,std::move(*lease));
            auto const& matcher=session->route_snapshot ? session->route_snapshot->matcher : policy;
            auto stop=session->stop.get_token();
            auto on_error=session_error(*session);
            capy::run_async(context.get_executor(),stop,[] {},std::move(on_error))(
                serve_local(std::move(session),std::move(peer),context,matcher,
                            fixed_tcp_target ? &*fixed_tcp_target : nullptr,fixed_unix_target));
        }
    }
    auto Server::set_fixed_unix_target(std::string_view path) -> bool {
        if (running || !platform::unix_stream::address(path)) return false;
        fixed_unix_target=path;
        return true;
    }

    auto Server::start_unix(std::string_view path,unsigned workers) -> std::expected<void,std::error_code> {
        using namespace platform::unix_stream;
        if (running || workers!=1 || (fixed_unix_target.empty() && !fixed_tcp_target) || path==fixed_unix_target)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto owner=std::make_unique<ListenerPath>();
        Fd socket=unix_listener_detail::open_unix_socket();
        if (!socket) return std::unexpected(error());
        if (auto ec=owner->bind(socket.get(),path)) return std::unexpected(ec);
        if (::listen(socket.get(),SOMAXCONN)<0) return std::unexpected(error());
        if (owner->directory) (void)::flock(owner->directory.get(),LOCK_UN);
        if (auto prepared=prepare_routing(1);!prepared) return std::unexpected(prepared.error());
        if (auto activated=activate_context();!activated) return std::unexpected(activated.error());
        listener_readiness.emplace(context);
        if (auto ec=listener_readiness->assign(socket.get())) {
            if (shared_context) { stop(); return std::unexpected(ec); }
            stop_outbound_contexts();
            context.restart();
            (void)context.run();
            finish_outbound_contexts();
            return std::unexpected(ec);
        }
        (void)socket.release();
        unix_listener_cleanup=[owner=std::move(owner)]() noexcept {owner->close();};
        inbound_type=Inbound::fixed_tcp;
        running=accepting=accept_task_active=true;
        try {
            capy::run_async(context.get_executor(), [this]() noexcept {
                accept_task_active=false;
                if (accepting) { running=accepting=false; close_listener(); }
            },
                [this](std::exception_ptr) noexcept {
                try {record_failure({FailureKind::accept_task,{}});} catch (...) {}
                running=accepting=accept_task_active=false;
                close_listener();
            })(accept_unix());
        } catch (...) {
            accept_task_active=false;
            stop();
            throw;
        }
        return {};
    }
}
