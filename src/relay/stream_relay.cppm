export module relay.stream_relay;
import std;
import capy;
import corosio;
import net.stream_relay;
import platform.socket_options;

export namespace relay::stream_relay {
    // Inbound supplies read, send and close_output operations for a byte stream.
    // Session owns either the direct socket or the selected outbound stream.
    // Both directions run on the session's executor; its owner must drain them.

    // A successful dial fixes the tunnel choice until both directions drain.
    // Session::close cancels that tunnel without replacing it.
    template<class Session,class Inbound,bool Upload,bool Tunnel>
    struct InboundAdapter {
        Session& session;
        Inbound& incoming;
        static constexpr bool socket_input=!Upload && !Tunnel;
        static constexpr bool socket_output=Upload && !Tunnel;
        static constexpr bool locked_output=false;
        static constexpr std::size_t max_read_size = []() constexpr -> std::size_t {
            if constexpr (!Upload && requires { Inbound::max_write_chunk; }) return Inbound::max_write_chunk;
            else return 0;
        }();

        auto input_handle() const noexcept -> std::uintptr_t requires socket_input {
            if constexpr (requires { { session.target.native_handle() } -> std::integral; })
                return platform::to_socket_handle(session.target.native_handle());
            else return platform::kInvalidSocketHandle;
        }
        auto output_handle() const noexcept -> std::uintptr_t requires socket_output {
            if constexpr (requires { { session.target.native_handle() } -> std::integral; })
                return platform::to_socket_handle(session.target.native_handle());
            else return platform::kInvalidSocketHandle;
        }

        auto start() const noexcept -> bool { return true; }
        auto read(std::span<std::uint8_t> bytes) {
            if constexpr (Upload) return incoming.read(bytes);
            else if constexpr (Tunnel) return session.tunnel->read(bytes);
            else return session.target.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
        }
        template<class Error> auto eof(Error const& error,std::size_t) { return capy::is_eof(error); }
        template<class Error> auto invalid_read(Error const& error,std::size_t n,std::size_t size) {
            return error || !n || n>size || session.closed;
        }
        template<class Result> auto invalid_read(Result const& result) { return !result || session.closed; }
        auto read_failed() {}
        auto after_read() { session.touched=std::chrono::steady_clock::now(); }
        auto meters_output() const requires requires {session.meters_principal_bytes();} {
            return session.meters_principal_bytes();
        }
        auto reserve_output(net::stream_relay::StreamCredit& credit,std::size_t size)
            requires requires {session.reserve_principal_stream(credit,Upload,size);} {
            return session.reserve_principal_stream(credit,Upload,size);
        }
        auto close_now() requires (Upload && !Tunnel) { return !session.target.shutdown(corosio::shutdown_send); }
        auto close_output() requires (!Upload || Tunnel) {
            if constexpr (Upload) return session.tunnel->close_output();
            else return incoming.close_output();
        }
        auto write(std::span<std::uint8_t const> bytes) {
            if constexpr (!Upload) return incoming.send(bytes);
            else if constexpr (Tunnel) return session.tunnel->send(bytes);
            else return session.target.write_some(capy::const_buffer(bytes.data(),bytes.size()));
        }
        template<class Error> auto invalid_write(Error const& error,std::size_t n,std::size_t size) {
            return error || !n || n>size || session.closed;
        }
        auto write_failed() {}
        auto after_write() {}
        auto delivered(std::size_t size) {
            if constexpr (Upload || !requires {incoming.accounts_download;})
                session.count_traffic(Upload,size);
        }
    };

    template<class Session,class Inbound>
    auto upload(Session& session,Inbound& incoming) -> capy::quitter<bool> {
        if (session.tunnel) return net::stream_relay::transfer<capy::quitter>(InboundAdapter<Session,Inbound,true,true>{session,incoming});
        return net::stream_relay::transfer<capy::quitter>(InboundAdapter<Session,Inbound,true,false>{session,incoming});
    }

    template<class Session,class Inbound>
    auto download(Session& session,Inbound& incoming) -> capy::quitter<bool> {
        if (session.tunnel) return net::stream_relay::transfer<capy::quitter>(InboundAdapter<Session,Inbound,false,true>{session,incoming});
        return net::stream_relay::transfer<capy::quitter>(InboundAdapter<Session,Inbound,false,false>{session,incoming});
    }

    // A failed direction closes the session before the join cancels and drains
    // its sibling. Successful EOF leaves the other direction running.
    template<class Session>
    auto direction(Session& session,capy::quitter<bool> operation) -> capy::task<capy::results<>> {
        try {
            if (co_await std::move(operation)) co_return capy::results<>{};
            session.close();
            co_return capy::results<>{std::make_error_code(std::errc::io_error)};
        } catch (...) {
            session.close();
            throw;
        }
    }
}
