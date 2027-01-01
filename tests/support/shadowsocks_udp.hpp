#pragma once
#include "../../include/nexus/protocol_listener.h"

// Only the clock and client ID are controlled. The packet filter, AEAD,
// key derivation, nonce generation and replay windows are production code.
namespace ss_test {
    using Bytes = std::vector<std::uint8_t>;
    using View = std::span<std::uint8_t const>;
    using Id = std::array<std::uint8_t, 8>;
    using Time = std::chrono::steady_clock::time_point;
    using ss2022::Error;
    using ss2022::Result;
    inline constexpr std::string_view aes128 = "2022-blake3-aes-128-gcm";
    inline constexpr std::string_view aes256 = "2022-blake3-aes-256-gcm";
    inline constexpr std::string_view chacha = "2022-blake3-chacha20-poly1305";

    struct Datagram {
        Bytes address, payload;
    };

    class UdpClient {
        static inline thread_local std::int64_t wall_, tick_;
        static inline thread_local std::uint64_t next_;
        nx_key_services_v1 services_ = *relay::plugin::key_services();
        std::uint64_t id_;
        std::unique_ptr<ss2022::Profile> profile_;
        std::unique_ptr<void, decltype(&ss2022::destroy_packets)> session_{nullptr, ss2022::destroy_packets};

        auto sample(Time now, std::uint64_t wall) const -> void {
            wall_ = static_cast<std::int64_t>(wall);
            tick_ = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
        }

    public:
        UdpClient(View key, Id id, std::string_view method = aes128, View identity = {})
            : id_(ss2022::read_be<std::uint64_t>(id.data())) {
            services_.wall_seconds = [] { return wall_; };
            services_.monotonic_ns = [] { return tick_; };
            services_.unique_id = [](std::uint64_t* out) { *out = next_++; return 0; };
            std::array keys{ss2022::view(key), ss2022::view(identity)};
            auto crypto = ss2022::Crypto::resolve(services_, method);
            if (!crypto) return;
            auto config = ss2022::Profile::create(*crypto, NX_OUTBOUND, NX_PACKET_NATIVE,
                std::span{keys}.first(identity.empty() ? 1 : 2));
            if (!config) return;
            profile_ = std::move(*config);
            session_.reset(ss2022::packets.open(profile_.get()));
        }
        UdpClient(UdpClient const&) = delete;
        auto operator=(UdpClient const&) -> UdpClient& = delete;

        [[nodiscard]] auto request(View address, View payload, Time now, std::uint64_t wall, Bytes wire = {})
            -> Result<Bytes> {
            if (!session_) return std::unexpected(Error::state);
            if (address.empty() || address.size() > ss2022::max_address ||
                payload.size() > ss2022::max_body - 2 - address.size()) return std::unexpected(Error::length);
            sample(now, wall);
            next_ = id_ + (address.front() == 4);
            Bytes frame(address.begin(), address.end());
            frame.resize(address.size() + 2);
            ss2022::write_be(frame.data() + address.size(), static_cast<std::uint16_t>(payload.size()));
            frame.append_range(payload);
            wire.resize(std::min(ss2022::max_body, frame.size() + ss2022::packets.overhead));
            nx_buffer out{wire.data(), wire.size(), 0, 0};
            if (ss2022::packets.encode(session_.get(), frame.data(), frame.size(), &out) != NX_READY ||
                !nx_buffer_valid(&out) || out.offset) return std::unexpected(Error::state);
            wire.resize(out.length);
            return wire;
        }

        [[nodiscard]] auto receive(View input, Time now, std::uint64_t wall) -> Result<Datagram> {
            if (!session_) return std::unexpected(Error::state);
            sample(now, wall);
            Bytes wire(input.begin(), input.end());
            nx_buffer out{wire.data(), wire.size(), 0, wire.size()};
            auto status = ss2022::packets.decode(session_.get(), &out);
            if (status != NX_READY || !nx_buffer_valid(&out))
                return std::unexpected(status == NX_PACKET_DROP ? Error::rejected : Error::state);
            auto frame = View{wire}.subspan(out.offset, out.length);
            auto size = ss2022::address_size(frame);
            if (!size || frame.size() < size + 2 ||
                ss2022::read_be<std::uint16_t>(frame.data() + size) != frame.size() - size - 2)
                return std::unexpected(Error::length);
            return Datagram{Bytes(frame.begin(), frame.begin() + size), Bytes(frame.begin() + size + 2, frame.end())};
        }
    };
}
