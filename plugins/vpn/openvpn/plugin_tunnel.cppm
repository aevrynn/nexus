module;
#include <nexus/protocol_ip.h>
#include <nexus/protocol_tls_memory.h>
export module plugin.openvpn.tunnel;
import std;
export import plugin.openvpn.profile;
import plugin.openvpn.mssfix;

export namespace ovpn {
    inline constexpr auto never = std::numeric_limits<std::uint64_t>::max();
    [[nodiscard]] inline auto nanos(std::uint64_t ms) noexcept -> std::uint64_t {
        return ms > never / 1000000 ? never : ms * 1000000;
    }

    struct Attempt {
        std::uint64_t delay{};
        bool retry_here{}, retried{}, stop{};
    };

    enum class Inner { invalid, ip, ping, occ, exit };
    [[nodiscard]] inline auto inner(CompressionFraming framing, std::span<std::uint8_t>& data) noexcept -> Inner {
        if (data.empty()) return Inner::invalid;
        if (framing == CompressionFraming::stub_v1_fa) {
            if (data.front() != 0xfa) return Inner::invalid;
            data = data.subspan(1);
        } else if (framing == CompressionFraming::stub_v2 && data.front() == 0x50) {
            if (data.size() < 2 || data[1]) return Inner::invalid;
            data = data.subspan(2);
        }
        if (data.empty()) return Inner::invalid;
        if (std::ranges::starts_with(data, occ_magic))
            return data.size() > 16 && data[16] == 5 ? Inner::exit : Inner::occ;
        return std::ranges::equal(data, ping_magic) ? Inner::ping : Inner::ip;
    }

    // Complete records are dispatched directly out of the current read.
    // Only a split length or split record needs retained storage.
    struct TcpFrames {
        Bytes partial;
        template<class Deliver>
        [[nodiscard]] auto feed(this TcpFrames& self, Packet input, Deliver&& deliver) -> bool {
            while (!input.empty()) {
                if (!self.partial.empty()) {
                    if (self.partial.size() == 1) {
                        self.partial.push_back(input.front());
                        input = input.subspan(1);
                    }
                    auto size = read_be<std::uint16_t>(self.partial);
                    if (!size) return false;
                    auto n = std::min(input.size(), 2u + size - self.partial.size());
                    self.partial.append_range(input.first(n));
                    input = input.subspan(n);
                    if (self.partial.size() < 2u + size) return true;
                    if (!deliver(Packet(self.partial).subspan(2))) return false;
                    self.partial.clear();
                    continue;
                }
                auto frame = decode_tcp_frame(input);
                if (!frame) return false;
                if (!*frame) { self.partial.assign_range(input); return true; }
                if (!deliver(**frame)) return false;
                input = input.subspan(2 + (**frame).size());
            }
            return true;
        }
    };

    struct Outcome {
        std::vector<Bytes> wire;
        bool established{}, rekeyed{}, token{}, exit{}, authenticated{}, invalid_source{};
    };

    struct Exchange {
        std::unique_ptr<nx_tls_memory, void(*)(nx_tls_memory*)> handle;
        Bytes records, plain;
        std::optional<KeyMethod2Client> client_key;
        std::optional<KeyMaterial> keys;
        Cipher cipher{};
        bool connected{}, rollback{};

        Exchange(nx_tls_memory* state, nx_tls_memory_v1 const& tls) : handle(state, tls.close) {}
        ~Exchange() { cleanse(plain); cleanse(records); }

        auto consume(this Exchange& self, std::size_t n) noexcept -> void {
            auto& data = self.plain;
            auto rest = data.size() - n;
            if (rest) std::memmove(data.data(), data.data() + n, rest);
            cleanse(std::span(data).subspan(rest));
            data.resize(rest);
        }
    };

    class Tunnel {
        enum class Phase { reset, tls, keys, push, up, soft_reset, staged, closing, closed };
        using Wrapper = std::variant<std::monostate, TlsAuthCodec, TlsCryptCodec, TlsCryptV2ClientCodec, TlsCryptV2ServerCodec>;

        Profile const& cfg_;
        nx_tls_memory_v1 const& tls_;
        Transport transport_;
        std::uint16_t mtu_;
        LeasePool* pool_;
        Attempt* attempt_;
        ControlChannel control_;
        Wrapper wrapper_;
        DataChannel data_;
        // Release the complete handshake and key buffers on transition to
        // the long-lived data phase, including after failed renegotiation.
        std::unique_ptr<Exchange> exchange_;
        std::optional<Lease> lease_;
        std::unique_ptr<PushConfig> push_;
        std::optional<std::string> certificate_;
        std::string username_, token_user_, token_;
        Phase phase_{Phase::reset};
        CompressionFraming compression_{};
        std::uint32_t epoch_{}, restart_s_{};
        std::uint16_t ping_s_{};
        std::uint8_t exit_count_{};
        std::uint64_t deadline_{}, staged_{}, activated_{}, last_tx_{}, last_rx_{};
        bool active_{}, nocache_{}, renewed_token_{};

        [[nodiscard]] auto init_wrapper() -> bool;
        [[nodiscard]] auto emit(ControlPacket const& packet, Outcome& out) -> bool;
        [[nodiscard]] auto seal_notice(Packet wire) -> std::optional<Bytes>;
        [[nodiscard]] auto decode(Packet wire) -> std::expected<ControlPacket, std::string>;
        [[nodiscard]] auto flush(std::uint64_t now, Outcome& out) -> bool;
        [[nodiscard]] auto start_tls(std::uint64_t now) -> bool;
        [[nodiscard]] auto send(Packet plain) -> bool;
        [[nodiscard]] auto pump(std::uint64_t now, Outcome& out) -> bool;
        [[nodiscard]] auto client_hello() -> bool;
        [[nodiscard]] auto client_step(std::uint64_t now, Outcome& out) -> bool;
        [[nodiscard]] auto client_notice(std::string_view message, std::uint64_t now, Outcome& out) -> bool;
        [[nodiscard]] auto server_step(std::uint64_t now, Outcome& out) -> bool;
        [[nodiscard]] auto deny(std::string_view reason) -> bool;
        auto abort(std::uint64_t now) -> void;
        auto close() -> void;
        auto promote(std::uint64_t now, Outcome& out) -> void;
        auto request_reset(std::uint64_t now, Outcome& out) -> void;
        auto process(ControlPacket packet, std::uint64_t now, Outcome& out) -> bool;

    public:
        Tunnel(Profile const& profile, nx_tls_memory_v1 const& tls, Transport transport, std::uint16_t mtu,
               std::uint64_t sid, std::uint64_t now, std::uint64_t deadline,
               LeasePool* pool, Attempt* attempt);
        ~Tunnel();
        Tunnel(Tunnel const&) = delete;
        auto operator=(Tunnel const&) -> Tunnel& = delete;

        [[nodiscard]] auto begin(std::uint64_t now) -> Outcome;
        [[nodiscard]] auto input(Packet packet, std::uint64_t now) -> Outcome;
        [[nodiscard]] auto open(Packet wire, std::span<std::uint8_t> storage, std::uint64_t now, Outcome& out) -> Packet;
        [[nodiscard]] auto seal(std::span<std::uint8_t> out, Packet ip, std::uint64_t now) -> std::optional<std::size_t>;
        [[nodiscard]] auto tick(std::uint64_t now) -> Outcome;
        [[nodiscard]] auto rekey(std::uint64_t now) -> Outcome;
        [[nodiscard]] auto deadline(std::uint64_t now) const -> std::uint64_t;
        [[nodiscard]] auto exit_packets() -> std::vector<Bytes>;
        [[nodiscard]] auto closed(this Tunnel const& self) noexcept -> bool { return self.phase_ == Phase::closed; }
        [[nodiscard]] auto started(this Tunnel const& self) noexcept -> bool { return self.control_.handshake_started(); }
        [[nodiscard]] auto established(this Tunnel const& self) noexcept -> bool { return self.active_ && self.data_.ready(); }
        [[nodiscard]] auto peer(this Tunnel const& self) noexcept -> std::uint32_t {
            return self.lease_ ? self.lease_->peer_id : 0;
        }
        [[nodiscard]] auto revision(this Tunnel const& self) noexcept -> std::uint64_t {
            return self.lease_ ? self.lease_->revision : 0;
        }
        [[nodiscard]] auto username(this Tunnel const& self) noexcept -> std::string_view { return self.username_; }
        [[nodiscard]] auto certificate(this Tunnel const& self) noexcept -> std::optional<std::string> const& { return self.certificate_; }
        [[nodiscard]] auto cipher(this Tunnel const& self) noexcept -> Cipher { return self.data_.active_cipher(); }
        [[nodiscard]] auto key_id(this Tunnel const& self) noexcept -> std::uint8_t { return self.data_.active_key_id(); }
        [[nodiscard]] auto take_push(this Tunnel& self) -> std::unique_ptr<PushConfig> { return std::move(self.push_); }
    };
}
