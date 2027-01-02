module;
#include "../../../include/nexus/protocol_datagram_transform.h"
export module relay.datagram_transform;
import std;
import config.kdl_common;
import relay.module_loader;
import relay.plugin_keys;
import relay.plugin_options;
import net.datagram_driver;
import quic.datagram_port;
import corosio;

export namespace relay::datagram_transform {
    class Profile {
        nx_datagram_transform_v1 const* table_ = nullptr;
        void* profile_ = nullptr;
        nx_datagram_transform_plan plan_{};

    public:
        Profile() = default;
        Profile(Profile&& other) noexcept
            : table_(other.table_), profile_(std::exchange(other.profile_, nullptr)), plan_(other.plan_) {}
        auto operator=(Profile&& other) noexcept -> Profile& {
            if (this != &other) {
                if (profile_) table_->release(profile_);
                table_ = other.table_;
                profile_ = std::exchange(other.profile_, nullptr);
                plan_ = other.plan_;
            }
            return *this;
        }
        ~Profile() { if (profile_) table_->release(profile_); }

        static auto load(std::string const& library, config::kdl::OptionBlock const& block)
            -> std::expected<Profile, std::string> {
            auto module = relay::plugin_descriptor(library, {}, NX_TRANSPORT);
            if (!module) return std::unexpected(std::move(module.error()));
            auto* table = nx_protocol_datagram_transform(*module);
            if (!nx_datagram_transform_valid(table)) return std::unexpected("missing datagram transform role");
            plugin::Options options;
            if (auto result = options.assign(block); !result) return std::unexpected(std::move(result.error()));
            Profile value;
            value.table_ = table;
            value.profile_ = table->configure(plugin::key_services(), options.get(), &value.plan_);
            if (!value.profile_) {
                auto field = options.error();
                return std::unexpected(field.empty() ? "datagram transform rejected its options"
                                                     : "invalid datagram transform field " + field);
            }
            auto plan = value.plan_;
            if (value.overhead() > 300 || (plan.flags & ~NX_DATAGRAM_TRANSFORM_NOISE) ||
                ((plan.flags & NX_DATAGRAM_TRANSFORM_NOISE) && !table->noise))
                return std::unexpected("invalid datagram transform plan");
            return value;
        }

        explicit operator bool() const noexcept { return profile_ != nullptr; }
        auto overhead() const noexcept -> std::size_t { return std::size_t(plan_.headroom) + plan_.tailroom; }
        auto headroom() const noexcept -> std::size_t { return plan_.headroom; }
        auto noise() const noexcept -> bool { return (plan_.flags & NX_DATAGRAM_TRANSFORM_NOISE) != 0; }
        auto table() const noexcept -> nx_datagram_transform_v1 const& { return *table_; }
        auto open() const noexcept -> void* { return table_->open(profile_); }
    };

    using Byte = std::uint8_t;
    using Clock = net::DatagramClock;
    using Time = Clock::time_point;

    inline auto socket_address(corosio::endpoint const& peer) noexcept -> nx_socket_address {
        nx_socket_address result{.port = peer.port()};
        if (peer.is_v6()) {
            auto ip = peer.address().to_v6();
            auto bytes = ip.to_bytes();
            result.ip.family = 6;
            result.scope_id = static_cast<std::uint32_t>(ip.scope_id());
            std::ranges::copy(bytes, result.ip.bytes);
        } else {
            auto bytes = peer.address().to_v4().to_bytes();
            result.ip.family = 4;
            std::ranges::copy(bytes, result.ip.bytes);
        }
        return result;
    }

    template<class Lower>
    class PortWrapper {
        static constexpr auto noise_token = std::numeric_limits<std::uint64_t>::max();
        struct Pending {
            net::DatagramOutput output;
            std::vector<Byte> bytes;
            Time at;
        };
        struct Queue {
            std::vector<Pending> items;

            auto next() const noexcept { return std::ranges::min_element(items, {}, &Pending::at); }
        };
        Lower& lower_;
        Profile const& profile_;
        void* instance_ = nullptr;
        std::unique_ptr<Queue> queue_;

        static auto checked(nx_buffer const& buffer, std::span<Byte> storage) noexcept -> bool {
            return buffer.base == storage.data() && buffer.capacity == storage.size() && nx_buffer_valid(&buffer);
        }

        auto dequeue(std::span<Byte> output, Time now) -> std::optional<net::DatagramOutput> {
            if (!queue_) return std::nullopt;
            auto& items = queue_->items;
            while (!items.empty()) {
                auto next = std::ranges::min_element(items, {}, &Pending::at);
                if (next->at > now) break;
                auto packet = std::move(*next);
                items.erase(next);
                if (packet.bytes.size() > output.size()) continue;
                std::ranges::copy(packet.bytes, output.begin());
                return packet.output;
            }
            return std::nullopt;
        }

        auto collect(net::DatagramOutput const& inner, Time now, std::size_t capacity) -> bool {
            struct Emit {
                Queue& queue;
                corosio::endpoint const& peer;
                Time now;
                std::size_t capacity;
                static auto write(void* ctx, Byte const* bytes, std::size_t size, std::uint64_t ns) noexcept -> int {
                    auto& self = *static_cast<Emit*>(ctx);
                    if (self.queue.items.size() >= 63) return 0;
                    if (!bytes || !size || size > self.capacity) return 1;
                    auto delay = std::chrono::nanoseconds(std::min(ns, std::uint64_t{10000000000}));
                    try {
                        self.queue.items.push_back({{self.peer, size, noise_token, false, false},
                                                   {bytes, bytes + size}, self.now + delay});
                    } catch (...) { return 0; }
                    return 1;
                }
            };
            auto peer = socket_address(inner.peer);
            Emit emit{*queue_, inner.peer, now, capacity};
            auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
            return !profile_.table().noise(instance_, &peer, ns < 0 ? 0 : std::uint64_t(ns), Emit::write, &emit);
        }

    public:
        using Failure = typename Lower::Failure;
        PortWrapper(Lower& lower, Profile const& profile) noexcept : lower_(lower), profile_(profile) {}
        PortWrapper(PortWrapper const&) = delete;
        auto operator=(PortWrapper const&) -> PortWrapper& = delete;
        ~PortWrapper() { if (instance_) profile_.table().close(instance_); }

        auto open() -> bool {
            if (!profile_) return true;
            instance_ = profile_.open();
            if (!instance_) return false;
            if (profile_.noise()) queue_ = std::make_unique<Queue>();
            return true;
        }

        auto request_stop() noexcept -> void { lower_.request_stop(); }
        auto stop() noexcept -> void { lower_.stop(); }
        auto drain() noexcept -> void { lower_.drain(); }

        auto next_expiry() const noexcept -> net::DatagramDeadline {
            auto deadline = lower_.next_expiry();
            if (queue_ && !queue_->items.empty()) {
                auto due = queue_->next()->at;
                if (!deadline || due < *deadline) return due;
            }
            return deadline;
        }
        auto expire(Time now) -> std::expected<void, Failure> { return lower_.expire(now); }
        auto transmitted(std::uint64_t token, Time now) -> std::expected<void, Failure> {
            return token == noise_token ? std::expected<void, Failure>{} : lower_.transmitted(token, now);
        }
        auto mtu_rejected(std::uint64_t token, Time now) -> std::expected<void, Failure> {
            return token == noise_token ? std::expected<void, Failure>{} : lower_.mtu_rejected(token, now);
        }

        auto receive(corosio::endpoint const& peer, std::span<Byte> bytes, Time now) -> std::expected<void, Failure> {
            if (!instance_) return lower_.receive(peer, bytes, now);
            nx_buffer buffer{bytes.data(), bytes.size(), 0, bytes.size()};
            auto result = profile_.table().decode(instance_, &buffer);
            if (result > 0) return {};
            if (result < 0 || !checked(buffer, bytes))
                return std::unexpected(Failure{quic::DatagramPortError::invalid_output});
            return lower_.receive(peer, bytes.subspan(buffer.offset, buffer.length), now);
        }

        auto output(std::span<Byte> bytes, Time now) -> std::expected<std::optional<net::DatagramOutput>, Failure> {
            if (!instance_) return lower_.output(bytes, now);
            if (auto pending = dequeue(bytes, now)) return pending;
            auto overhead = profile_.overhead();
            if (bytes.size() <= overhead) return std::nullopt;
            auto packet = lower_.output(bytes.subspan(profile_.headroom(), bytes.size() - overhead), now);
            if (!packet || !*packet) return packet;
            auto& inner = **packet;
            if (inner.size > bytes.size() - overhead)
                return std::unexpected(Failure{quic::DatagramPortError::invalid_output});
            nx_buffer buffer{bytes.data(), bytes.size(), profile_.headroom(), inner.size};
            if (queue_ && !collect(inner, now, bytes.size()))
                return std::unexpected(Failure{quic::DatagramPortError::invalid_output});
            if (profile_.table().encode(instance_, &buffer) || !checked(buffer, bytes))
                return std::unexpected(Failure{quic::DatagramPortError::invalid_output});
            if (buffer.offset) std::memmove(bytes.data(), bytes.data() + buffer.offset, buffer.length);
            inner.size = buffer.length;
            if (queue_ && !queue_->items.empty() && queue_->next()->at <= now) {
                queue_->items.push_back({inner, {bytes.data(), bytes.data() + buffer.length}, now});
                return dequeue(bytes, now);
            }
            return packet;
        }

        auto output_batch(std::span<Byte> bytes, Time now) -> std::expected<std::optional<net::DatagramBatchOutput>, Failure>
            requires requires(Lower& lower) { lower.output_batch(bytes, now); } {
            if (!instance_) return lower_.output_batch(bytes, now);
            auto packet = output(bytes.first(std::min<std::size_t>(bytes.size(), 1500)), now);
            if (!packet) return std::unexpected(packet.error());
            if (!*packet) return std::nullopt;
            auto const& value = **packet;
            return net::DatagramBatchOutput{value.peer, value.size, static_cast<std::uint16_t>(value.size), value.token,
                                            value.mtu_probe, value.mtu_recoverable};
        }
    };
}
