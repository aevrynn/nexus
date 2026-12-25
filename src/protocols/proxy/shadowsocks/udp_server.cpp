module shadowsocks.udp_server;
import std;
namespace shadowsocks {
    auto UdpServer::receive(std::span<std::uint8_t const> psk,std::span<std::uint8_t const> wire,
        UdpPeer peer,std::chrono::steady_clock::time_point now,std::uint64_t wall,bool allow_new,
        std::optional<UdpRequestIdentity> identity,UdpRequestStorage* storage)
        -> std::expected<UdpAccepted,UdpSessionError> {
        return sessions_->receive(psk,wire,peer,now,wall,{listener_generation_,allow_new,identity,storage});
    }
    auto UdpServer::forward(UdpAccepted const& packet,UdpPeer target)
        -> std::expected<void,UdpServerFailure> {
        UdpSessionHandle handle{packet.packet.session_id,packet.generation,packet.owner};
        auto credit=reserve_bytes(handle,true,packet.packet.payload.size(),std::chrono::steady_clock::now());
        if (!credit) return std::unexpected(UdpServerFailure{current(handle) ? UdpSessionError::byte_quota : UdpSessionError::missing});
        auto sent=relay_.send(packet.packet.session_id,target,packet.packet.payload);
        if (sent) credit->complete(packet.packet.payload.size());
        if (!sent) return std::unexpected(UdpServerFailure{sent.error()});
        return {};
    }
    auto UdpServer::tunnel_response(std::span<std::uint8_t const> psk,UdpSessionHandle const& session,UdpPeer source,
        std::span<std::uint8_t const> payload,std::chrono::steady_clock::time_point now,std::uint64_t wall)
        -> std::expected<std::optional<UdpResponse>,UdpSessionError> {
        if (!current(session)) return std::unexpected(UdpSessionError::missing);
        UdpResponse output;
        auto ready=sessions_->response_from(output,psk,session.id,source,payload,now,wall,listener_generation_);
        if (!ready) return std::unexpected(ready.error());
        if (!*ready) return std::optional<UdpResponse>{};
        return std::optional{std::move(output)};
    }
    auto UdpServer::poll_into(UdpResponse& output,std::optional<std::uint64_t> key,
        std::span<std::uint8_t const> psk,std::chrono::steady_clock::time_point now,std::uint64_t wall)
        -> std::expected<bool,UdpServerFailure> {
        UdpRelay::ReceiveBuffer buffer;
        auto result=relay_.poll_into(buffer,key);
        if (!result) return std::unexpected(UdpServerFailure{result.error()});
        if (!*result) return false;
        auto const& reply=**result;
        auto ready=sessions_->response_from(output,psk,reply.session,reply.source,reply.payload,now,wall,listener_generation_);
        if (!ready) return std::unexpected(UdpServerFailure{ready.error()});
        return *ready;
    }
    namespace {
        auto poll_owned(UdpServer& server,std::optional<std::uint64_t> key,std::span<std::uint8_t const> psk,
            std::chrono::steady_clock::time_point now,std::uint64_t wall)
            -> std::expected<std::optional<UdpResponse>,UdpServerFailure> {
            UdpResponse output;
            auto ready=server.poll_into(output,key,psk,now,wall);
            if (!ready) return std::unexpected(ready.error());
            if (!*ready) return std::optional<UdpResponse>{};
            return std::optional{std::move(output)};
        }
    }
    auto UdpServer::poll(std::span<std::uint8_t const> psk,std::chrono::steady_clock::time_point now,std::uint64_t wall)
        -> std::expected<std::optional<UdpResponse>,UdpServerFailure> {
        return poll_owned(*this,{},psk,now,wall);
    }
    auto UdpServer::poll_session(std::uint64_t key,std::span<std::uint8_t const> psk,
        std::chrono::steady_clock::time_point now,std::uint64_t wall)
        -> std::expected<std::optional<UdpResponse>,UdpServerFailure> {
        return poll_owned(*this,key,psk,now,wall);
    }
    auto UdpServer::expire(std::chrono::steady_clock::time_point now,std::uint64_t wall)
        -> std::expected<std::size_t,UdpSessionError> {
        auto expired=sessions_->expire(now,wall,listener_generation_);
        if (!expired) return std::unexpected(expired.error());
        for (auto const& id:*expired) relay_.close(id);
        return expired->size();
    }
}
