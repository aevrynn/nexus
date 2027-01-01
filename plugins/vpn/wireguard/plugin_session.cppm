export module plugin.wireguard.session;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.crypto;

export namespace wireguard {
    // One authenticated generation. A and B have independent keys and
    // counters. Only a successful open can confirm a responder's session.
    class Session {
        crypto::Services const* services_;
        SecretKey send_, receive_;
        crypto::AeadContext sender_, receiver_;
        SendCounter counter_;
        ReplayWindow replay_;
        std::uint32_t local_, remote_;
        Clock::time_point born_;
        bool confirmed_, closed_ = false;

        [[nodiscard]] auto active(this Session& self, Clock::time_point now) noexcept -> bool {
            if (self.closed_) return false;
            if (now < self.born_ || now - self.born_ >= reject_after_time) {
                self.close();
                return false;
            }
            return true;
        }

    public:
        Session(crypto::Services const& services, SecretKey send, SecretKey receive, std::uint32_t local,
                std::uint32_t remote, bool initiator, Clock::time_point now) noexcept
            : services_(&services), send_(std::move(send)), receive_(std::move(receive)),
              local_(local), remote_(remote), born_(now), confirmed_(initiator) {}
        ~Session() { close(); }
        Session(Session const&) = delete;
        auto operator=(Session const&) -> Session& = delete;
        Session(Session&& other) noexcept
            : services_(other.services_), send_(std::move(other.send_)), receive_(std::move(other.receive_)),
              sender_(std::move(other.sender_)), receiver_(std::move(other.receiver_)), counter_(other.counter_),
              replay_(other.replay_), local_(other.local_), remote_(other.remote_), born_(other.born_),
              confirmed_(other.confirmed_), closed_(std::exchange(other.closed_, true)) {}
        auto operator=(Session&& other) noexcept -> Session& {
            if (this != &other) {
                close();
                services_ = other.services_;
                send_ = std::move(other.send_);
                receive_ = std::move(other.receive_);
                sender_ = std::move(other.sender_);
                receiver_ = std::move(other.receiver_);
                counter_ = other.counter_;
                replay_ = other.replay_;
                local_ = other.local_;
                remote_ = other.remote_;
                born_ = other.born_;
                confirmed_ = other.confirmed_;
                closed_ = std::exchange(other.closed_, true);
            }
            return *this;
        }

        auto close(this Session& self) noexcept -> void {
            if (std::exchange(self.closed_, true)) return;
            self.send_.clear();
            self.receive_.clear();
            self.sender_.close();
            self.receiver_.close();
        }

        // Staging reserves both header and tag in the queued packet. Padding
        // is zeroed on allocation and bounded by the negotiated inner MTU.
        static constexpr auto wire_size(std::size_t length, std::size_t mtu) noexcept -> std::size_t {
            return transport_overhead + std::min((length + 15) & ~std::size_t{15}, mtu);
        }
        [[nodiscard]] auto seal_staged(this Session& self, std::span<std::uint8_t> wire,
                                       Clock::time_point now) noexcept -> std::expected<void, Error> {
            if (!self.active(now)) return std::unexpected(Error::expired);
            if (!self.confirmed_) return std::unexpected(Error::not_confirmed);
            if (!self.sender_.prepare(*self.services_, crypto::Aead::chacha20_poly1305, self.send_.view()))
                return std::unexpected(Error::backend);
            auto counter = self.counter_.take();
            if (!counter) return std::unexpected(counter.error());
            write_transport_header(wire.first<transport_header_size>(), self.remote_, *counter);
            auto block = wire.subspan(transport_header_size);
            auto sealed = self.sender_.seal_to(block, transport_nonce(*counter), block.first(wire.size() - transport_overhead));
            if (!sealed) {
                self.services_->host->crypto->cleanse(wire.data(), wire.size());
                self.close();
                return std::unexpected(sealed.error());
            }
            return {};
        }

        [[nodiscard]] auto open_transport(this Session& self, TransportView const& transport, Clock::time_point now)
            -> std::expected<std::vector<std::uint8_t>, Error> {
            if (!self.active(now)) return std::unexpected(Error::expired);
            if (transport.receiver != self.local_) return std::unexpected(Error::invalid_state);
            auto acceptable = self.replay_.check(transport.counter);
            if (!acceptable) return std::unexpected(acceptable.error());
            if (!self.receiver_.prepare(*self.services_, crypto::Aead::chacha20_poly1305, self.receive_.view()))
                return std::unexpected(Error::backend);
            std::vector<std::uint8_t> plaintext(transport.ciphertext.size() - 16);
            auto opened = self.receiver_.open_to(plaintext, transport_nonce(transport.counter), transport.ciphertext);
            if (!opened) return std::unexpected(opened.error());
            self.replay_.commit_authenticated(transport.counter);
            self.confirmed_ = true;
            return plaintext;
        }

        auto confirmed(this Session const& self) noexcept -> bool { return self.confirmed_ && !self.closed_; }
        auto next_counter(this Session const& self) noexcept -> std::uint64_t { return self.counter_.next(); }
        auto last_received(this Session const& self) noexcept -> std::uint64_t { return self.replay_.last(); }
    };
}
