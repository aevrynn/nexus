export module snell.server_reply;
import std;
import crypto;
import snell.record;
import snell.kdf;
import snell.cipher;
import snell.async_record;
import capy;
import corosio;
export namespace snell {
    [[nodiscard]] inline auto encode_error_reply(std::uint8_t code, std::string_view message) -> Bytes {
        auto len = std::min<std::size_t>(message.size(), 255);
        Bytes payload(3 + len);
        std::size_t written;
        if (wire_codec().write_reply(2, code, reinterpret_cast<std::uint8_t const*>(message.data()), len,
                                     payload.data(), payload.size(), &written) || written != payload.size())
            throw std::logic_error("invalid Snell error reply");
        return payload;
    }
    [[nodiscard]] inline auto encode_tunnel_reply(View early) -> Bytes {
        if (early.size() == std::numeric_limits<std::size_t>::max()) throw std::length_error("Snell reply");
        Bytes payload(1 + early.size());
        std::size_t written;
        if (wire_codec().write_reply(0, 0, early.data(), early.size(), payload.data(), payload.size(), &written) ||
            written != payload.size()) throw std::logic_error("invalid Snell tunnel reply");
        return payload;
    }
    template<class Socket>
    auto server_initial_reply(Socket& socket,View psk,View payload,Deadline deadline)->capy::task<std::expected<Record<Cipher>,IoError>> {
        struct Guard {Socket& s;bool done=false;~Guard(){if(!done)s.cancel();}} guard{socket};
        if(std::chrono::steady_clock::now()>=deadline)co_return std::unexpected(IoError::timeout);
        std::array<std::uint8_t,16> salt{};std::array<std::uint8_t,1> choice{};
        if(!crypto::random_bytes(salt)||!crypto::random_bytes(choice))co_return std::unexpected(IoError::record);
        auto key=Key::derive(psk,salt);if(!key)co_return std::unexpected(IoError::record);
        Record<Cipher> writer{Cipher(std::move(*key))};Bytes padding(256+choice[0]);
        if(!crypto::random_bytes(padding))co_return std::unexpected(IoError::record);
        auto frame=writer.encode(payload,padding);if(!frame)co_return std::unexpected(IoError::record);
        Bytes wire(salt.begin(),salt.end());wire.insert(wire.end(),frame->begin(),frame->end());std::size_t off=0;
        while(off<wire.size()){
            if(std::chrono::steady_clock::now()>=deadline)co_return std::unexpected(IoError::timeout);
            auto op=socket.write_some(capy::const_buffer(wire.data()+off,wire.size()-off));
            auto [ec,n]=co_await corosio::timeout(std::move(op),deadline);
            if(capy::is_timeout(ec)||(!ec && std::chrono::steady_clock::now()>=deadline))co_return std::unexpected(IoError::timeout);
            if(ec||!n||n>wire.size()-off)co_return std::unexpected(IoError::transport);off+=n;
        }
        guard.done=true;co_return std::move(writer);
    }
    // Invoke only after destination/UDP association has been admitted. Returned
    // writer retains nonce state after the acknowledgement record.
    template<class Socket>
    auto server_reply(Socket& socket,View psk,Deadline deadline)->capy::task<std::expected<Record<Cipher>,IoError>> {
        static constexpr std::array<std::uint8_t,1> ok{0};
        co_return co_await server_initial_reply(socket,psk,ok,deadline);
    }
    template<class Socket>
    auto server_error_reply(Socket& socket,View psk,std::uint8_t code,std::string_view message,Deadline deadline)
      ->capy::task<std::expected<Record<Cipher>,IoError>> {
        auto payload=encode_error_reply(code,message);
        co_return co_await server_initial_reply(socket,psk,payload,deadline);
    }
}
