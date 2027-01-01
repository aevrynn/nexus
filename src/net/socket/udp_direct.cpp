module net.udp_direct;
import std;
import capy;
import corosio;
import platform.socket_options;

namespace net {
    auto UdpDirect::send(UdpTarget packet,UdpEndpoint candidate,std::span<std::uint8_t const> payload,UdpEndpoint const* source,std::optional<std::string_view> auth_user,
                         std::optional<std::chrono::steady_clock::time_point> deadline) -> std::expected<void,UdpDirectError> {
        if (closed_) return std::unexpected(UdpDirectError{UdpAuthorizationError::closed});
        auto target=udp_route(policy_,packet,candidate,source,auth_user);
        if (!target) return std::unexpected(UdpDirectError{target.error()});
        return send_ready(*target,payload,deadline.value_or(platform::SocketDeadline::max()));
    }
    auto UdpDirect::send_selected(UdpTarget packet,UdpEndpoint candidate,std::span<std::uint8_t const> payload,
                                  std::optional<std::chrono::steady_clock::time_point> deadline) -> std::expected<void,UdpDirectError> {
        if(closed_)return std::unexpected(UdpDirectError{UdpAuthorizationError::closed});
        auto target=udp_validate_candidate(packet,candidate);
        if(!target)return std::unexpected(UdpDirectError{target.error()});
        return send_ready(*target,payload,deadline.value_or(platform::SocketDeadline::max()));
    }
    auto UdpDirect::send_ready(UdpEndpoint target,std::span<std::uint8_t const> payload,
                               platform::SocketDeadline deadline) -> Result {
        if (deadline!=platform::SocketDeadline::max() && std::chrono::steady_clock::now()>=deadline)
            return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        auto token=authorization_.begin(target);
        if (!token) return std::unexpected(UdpDirectError{token.error()});
        return commit(*token,socket_.send(target,payload,deadline),deadline);
    }
    auto UdpDirect::commit(std::uint64_t token,std::expected<void,std::error_code> sent,
                           platform::SocketDeadline deadline) -> Result {
        auto expired=deadline!=platform::SocketDeadline::max() && std::chrono::steady_clock::now()>=deadline;
        auto finished=authorization_.finish(token,sent.has_value() && !expired);
        if (!finished) return std::unexpected(UdpDirectError{finished.error()});
        if (!sent) return std::unexpected(UdpDirectError{sent.error()});
        if (expired) return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        return {};
    }
    auto UdpDirect::send_protected(corosio::io_context& context,UdpTarget packet,UdpEndpoint candidate,
        std::span<std::uint8_t const> payload,platform::SocketDeadline deadline,bool const& session_closed)
        -> capy::task<Result> {
        if (closed_ || session_closed) co_return std::unexpected(UdpDirectError{UdpAuthorizationError::closed});
        auto target=udp_validate_candidate(packet,candidate);
        if (!target) co_return std::unexpected(UdpDirectError{target.error()});
        auto token=authorization_.begin(*target);
        if (!token) co_return std::unexpected(UdpDirectError{token.error()});
        struct Pending {
            UdpAuthorization& auth;
            std::uint64_t token;
            bool const& closed;
            ~Pending() { if (token) (void)auth.finish(token,false); }
        } pending{authorization_,*token,session_closed};
        auto sent=co_await socket_.send_protected(context,*target,payload,deadline,
            [](void* p) noexcept { return !static_cast<Pending*>(p)->closed; },&pending);
        co_return commit(std::exchange(pending.token,0),sent,deadline);
    }
    auto UdpDirect::poll(std::span<std::uint8_t> buffer,bool* dropped) -> std::expected<std::optional<UdpDirectReply>,UdpDirectError> {
        if (dropped) *dropped=false;
        if (closed_) return std::unexpected(UdpDirectError{UdpAuthorizationError::closed});
        if (buffer.size()>=65536) {
            auto packet=socket_.receive(buffer);
            if (!packet) return std::unexpected(UdpDirectError{packet.error()});
            if (!*packet) return std::optional<UdpDirectReply>{};
            auto meta=**packet;
            if (!meta.valid || !authorization_.accepts(meta.source)) {
                if (dropped) *dropped=true;
                return std::optional<UdpDirectReply>{};
            }
            return std::optional{UdpDirectReply{meta.source,meta.size}};
        }
        auto packet=socket_.peek(buffer);
        if (!packet) return std::unexpected(UdpDirectError{packet.error()});
        if (!*packet) return std::optional<UdpDirectReply>{};
        auto meta=**packet;
        auto consumed=socket_.consume();
        if (!consumed) return std::unexpected(UdpDirectError{consumed.error()});
        if (!*consumed) return std::optional<UdpDirectReply>{};
        if (**consumed!=meta.size || !meta.valid || !authorization_.accepts(meta.source)) {
            if (dropped) *dropped=true;
            return std::optional<UdpDirectReply>{};
        }
        return std::optional{UdpDirectReply{meta.source,meta.size}};
    }
    auto UdpDirect::native_handles() const noexcept -> std::array<int,2> {
        return closed_ ? std::array{-1,-1} : socket_.native_handles();
    }
    auto UdpDirect::close() noexcept -> void { closed_=true; authorization_.close(); socket_.close(); }
}
