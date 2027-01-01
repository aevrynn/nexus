module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_wire;
import std;
import relay.quic_application_profile;
import net.finalmask_udp;
import net.datagram_driver;
import quic.datagram_port;
import corosio;

export namespace relay::quic_app {
    // A client owns one path selector. Server packet transforms operate
    // before CID demultiplexing, with the listener's immutable binding.
    template<class Port>
    class Wire {
        using Time = net::DatagramClock::time_point;
        Binding const& binding_;
        Port& raw_;
        net::finalmask::UdpMaskPipeline pipeline_;
        net::finalmask::FinalMaskDatagramPort<Port> masked_;
        std::uint16_t primary_{}, active_{};
        Time next_{};

        auto advance(this Wire& self, Time now) noexcept -> void {
            std::uint32_t delay{};
            auto& profile = self.binding_;
            auto selected = profile.factory->next_port(profile.configuration(), self.active_, &delay);
            if (selected) self.active_ = selected;
            self.next_ = now + std::chrono::milliseconds(std::max(delay, 1u));
        }
        auto select(this Wire& self, auto& result, Time now) noexcept -> void {
            if (!self.primary_ || !result || !*result) return;
            if (now >= self.next_) self.advance(now);
            auto& peer = (**result).peer;
            peer = corosio::endpoint(peer.address(), self.active_ ? self.active_ : self.primary_);
        }
    public:
        using Failure = typename Port::Failure;
        Wire(Port& port, Binding const& binding) : binding_(binding), raw_(port), masked_(port, pipeline_) {}

        [[nodiscard]] auto initialize(this Wire& self, std::uint16_t primary) -> std::expected<void, std::string> {
            if (self.binding_.settings.path_selection) {
                self.primary_ = primary;
                self.advance(net::DatagramClock::now());
            }
            if (!self.binding_.masks.empty()) {
                auto mask = net::finalmask::UdpMaskPipeline::create(self.binding_.masks);
                if (!mask) return std::unexpected(mask.error());
                self.pipeline_ = std::move(*mask);
            }
            return {};
        }
        auto request_stop(this Wire& self) noexcept -> void { self.masked_.request_stop(); }
        auto stop(this Wire& self) noexcept -> void { self.masked_.stop(); }
        auto drain(this Wire& self) noexcept -> void { self.masked_.drain(); }
        auto next_expiry(this Wire const& self) noexcept -> net::DatagramDeadline {
            auto result = self.masked_.next_expiry();
            if (self.primary_ && (!result || self.next_ < *result)) return self.next_;
            return result;
        }
        auto expire(this Wire& self, Time now) -> std::expected<void, Failure> {
            if (self.primary_ && now >= self.next_) self.advance(now);
            return self.masked_.expire(now);
        }
        auto transmitted(this Wire& self, std::uint64_t token, Time now) -> std::expected<void, Failure> {
            return self.masked_.transmitted(token, now);
        }
        auto mtu_rejected(this Wire& self, std::uint64_t token, Time now) -> std::expected<void, Failure> {
            return self.masked_.mtu_rejected(token, now);
        }
        auto receive(this Wire& self, corosio::endpoint peer, std::span<Byte> bytes, Time now)
            -> std::expected<void, Failure> {
            auto const& binding = self.binding_;
            if (self.primary_ && peer.port() != self.primary_ &&
                (peer.port() == self.active_ || binding.factory->contains_port(binding.configuration(), peer.port())))
                peer = corosio::endpoint(peer.address(), self.primary_);
            if (auto n = binding.settings.prefix) {
                if (bytes.size() < n || binding.factory->transform(binding.configuration(), 0, bytes.data(), bytes.size()))
                    return {};
                bytes = bytes.subspan(n);
            }
            if (binding.masks.empty()) return self.raw_.receive(peer, bytes, now);
            return self.masked_.receive(peer, bytes, now);
        }
        auto output(this Wire& self, std::span<Byte> bytes, Time now)
            -> std::expected<std::optional<net::DatagramOutput>, Failure> {
            auto const& binding = self.binding_;
            auto n = binding.settings.prefix;
            if (n > bytes.size()) return std::unexpected(Failure{quic::DatagramPortError::invalid_output});
            auto result = binding.masks.empty() ? self.raw_.output(bytes.subspan(n), now)
                                                : self.masked_.output(bytes.subspan(n), now);
            if (n && result && *result) {
                (**result).size += n;
                if (binding.factory->transform(binding.configuration(), 1, bytes.data(), (**result).size))
                    return std::unexpected(Failure{quic::DatagramPortError::random});
            }
            self.select(result, now);
            return result;
        }
        auto output_batch(this Wire& self, std::span<Byte> bytes, Time now)
            -> std::expected<std::optional<net::DatagramBatchOutput>, Failure> {
            if (!self.binding_.settings.prefix) {
                auto batch = self.masked_.output_batch(bytes, now);
                self.select(batch, now);
                return batch;
            }
            auto result = self.output(bytes.first(std::min<std::size_t>(bytes.size(), 1500)), now);
            if (!result) return std::unexpected(result.error());
            if (!*result) return std::optional<net::DatagramBatchOutput>{};
            auto const& p = **result;
            return net::DatagramBatchOutput{p.peer, p.size, static_cast<std::uint16_t>(p.size), p.token,
                                            p.mtu_probe, p.mtu_recoverable};
        }
    };
}
