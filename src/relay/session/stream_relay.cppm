export module relay.stream_relay;
import std;
import capy;
import corosio;
import proxy.v4;
import relay;
import net.stream_relay;
import platform.socket_options;

export namespace relay::stream_relay {
    // Inbound supplies read, send and close_output operations for a byte stream.
    // Session owns either the direct socket or the selected outbound stream.
    // Both directions run on the session's executor; its owner must drain them.

    // Forwarding to the selected target is independent of the inbound
    // stream type, including partial writes and byte accounting.
    struct Target {
        Session& session;
        auto handle() const noexcept -> std::uintptr_t {
            return []<class Socket>(Socket& socket) {
                if constexpr (requires { { socket.native_handle() } -> std::integral; })
                    return platform::to_socket_handle(socket.native_handle());
                else return platform::kInvalidSocketHandle;
            }(session.target);
        }
        auto input_handle() const noexcept -> std::uintptr_t { return handle(); }
        auto output_handle() const noexcept -> std::uintptr_t { return handle(); }
        template<class Error> auto eof(Error const& error,std::size_t) const { return capy::is_eof(error); }
        template<class Error> auto invalid_read(Error const& error,std::size_t n,std::size_t size) const {
            return error || !n || n>size || session.closed;
        }
        template<class Result> auto invalid_read(Result const& result) const { return !result || session.closed; }
        template<class Error> auto invalid_write(Error const& error,std::size_t n,std::size_t size) const {
            return invalid_read(error,n,size);
        }
        auto after_write() const noexcept -> void {}
        auto delivered(std::size_t size) const { session.count_traffic(true,size); }
    };

    // A successful dial fixes the tunnel choice until both directions drain.
    // Session::close cancels that tunnel without replacing it.
    template<class Inbound,bool Upload>
    struct InboundAdapter {
        Session& session;
        Inbound incoming;
        bool const tunneled;
        bool const counted;
        std::size_t const limit;
        static constexpr bool socket_input=!Upload;
        static constexpr bool socket_output=Upload;
        static constexpr bool locked_output=false;
        auto read_limit() const noexcept -> std::size_t { return limit; }

        auto socket_peer() const noexcept -> Target { return {session}; }
        auto start() const noexcept -> bool { return true; }
        auto read(std::span<std::uint8_t> bytes) {
            if constexpr (Upload) return incoming.read(bytes);
            else return session.target.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
        }
        template<class Result> auto invalid_read(Result const& result) { return !result || session.closed; }
        auto read_failed() {}
        auto after_read() { session.touched=std::chrono::steady_clock::now(); }
        auto meters_output() const {
            return session.meters_principal_bytes();
        }
        auto reserve_output(net::stream_relay::StreamCredit& credit,std::size_t size) {
            return session.reserve_principal_stream(credit,Upload,size);
        }
        auto read_tunnel(std::span<std::uint8_t> bytes) requires (!Upload) { return session.tunnel->read(bytes); }
        auto write_tunnel(std::span<std::uint8_t const> bytes) requires Upload { return session.tunnel->send(bytes); }
        auto close_tunnel() requires Upload { return session.tunnel->close_output(); }
        auto close_now() requires Upload { return !session.target.shutdown(corosio::shutdown_send); }
        auto close_output() requires (!Upload) { return incoming.close_output(); }
        auto write(std::span<std::uint8_t const> bytes) {
            if constexpr (!Upload) return incoming.send(bytes);
            else return session.target.write_some(capy::const_buffer(bytes.data(),bytes.size()));
        }
        auto write_failed() {}
        auto delivered(std::size_t size) {
            if (Upload || counted) session.count_traffic(Upload,size);
        }
    };

    // Materialize the common byte-stream loops here, independently of
    // protocol modules. Specialized read awaiters keep their native type.
    using TaskReader=net::stream_relay::Reader<capy::task<std::expected<std::size_t,std::string>>>;
    using Writer=net::stream_relay::Writer;

    auto receive(Session& session,TaskReader input) -> capy::quitter<bool> {
        return net::stream_relay::transfer<capy::quitter>(
            InboundAdapter<TaskReader,true>{session,input,static_cast<bool>(session.tunnel),true,std::numeric_limits<std::size_t>::max()});
    }
    auto transmit(Session& session,Writer output,bool counted,std::size_t limit) -> capy::quitter<bool> {
        return net::stream_relay::transfer<capy::quitter>(
            InboundAdapter<Writer,false>{session,output,static_cast<bool>(session.tunnel),counted,limit});
    }

    template<class Inbound>
    auto upload(Session& session,Inbound& incoming) -> capy::quitter<bool> {
        auto input=net::stream_relay::reader(incoming);
        if constexpr (std::same_as<decltype(input),TaskReader>) return receive(session,input);
        else return net::stream_relay::transfer<capy::quitter>(
            InboundAdapter<decltype(input),true>{session,input,static_cast<bool>(session.tunnel),true,std::numeric_limits<std::size_t>::max()});
    }

    template<class Inbound>
    auto download(Session& session,Inbound& incoming) -> capy::quitter<bool> {
        constexpr std::size_t limit=[] {
            if constexpr (requires { Inbound::max_write_chunk; })
                if (Inbound::max_write_chunk) return std::size_t(Inbound::max_write_chunk);
            return std::numeric_limits<std::size_t>::max();
        }();
        constexpr bool counted=!requires { incoming.accounts_download; };
        return transmit(session,Writer::bind(incoming),counted,limit);
    }

    // A failed direction closes the session before the join cancels and drains
    // its sibling. Successful EOF leaves the other direction running.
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
