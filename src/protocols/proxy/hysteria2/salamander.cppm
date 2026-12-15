export module hysteria2.salamander;
import std;
import crypto;
import net.datagram_driver;
import quic.datagram_port;
import corosio;

export namespace hysteria2 {
    // The caller owns the wire salt and supplies fresh randomness for each
    // outgoing datagram. Applying the same transform decodes a received one.
    inline auto salamander_transform(std::span<std::uint8_t> payload,
        std::span<std::uint8_t const> password,std::span<std::uint8_t const,8> salt) noexcept -> void {
        std::array<std::uint8_t,32> mask{};
        crypto::blake2b_256_parts(mask,password,salt);
        std::array<std::uint64_t,4> words{};
        std::memcpy(words.data(),mask.data(),mask.size());
        auto* p=payload.data();
        std::size_t const n=payload.size();
        std::size_t i=0;
        for (; i+32<=n; i+=32) {
            std::array<std::uint64_t,4> blk{};
            std::memcpy(blk.data(),p+i,32);
            blk[0]^=words[0]; blk[1]^=words[1]; blk[2]^=words[2]; blk[3]^=words[3];
            std::memcpy(p+i,blk.data(),32);
        }
        for (std::size_t j=0; i+j<n; ++j) p[i+j]^=mask[j];
        crypto::cleanse(mask);
        crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(words.data()),sizeof(words)));
    }

    // The port retains ownership and send tokens. This adapter only transforms
    // the driver's packet buffer, before QUIC sees it or after QUIC seals it.
    template<class Port> class SalamanderPort {
        Port& port_;
        std::optional<std::span<std::uint8_t const>> password_;
        std::vector<std::pair<std::uint16_t,std::uint16_t>> hop_ranges_;
        std::chrono::milliseconds hop_interval_{0};
        std::chrono::milliseconds hop_interval_max_{0};
        std::uint16_t primary_port_=0, active_port_=0;
        net::DatagramClock::time_point next_hop_{};
        bool hopping_=false;

        auto pick_hop_delay() const noexcept -> std::chrono::milliseconds {
            if (hop_interval_max_ <= hop_interval_) return hop_interval_;
            auto diff = static_cast<std::uint64_t>((hop_interval_max_ - hop_interval_).count());
            std::uint64_t span = diff + 1;
            std::uint64_t limit = (std::numeric_limits<std::uint64_t>::max() / span) * span;
            for (unsigned attempt = 0; attempt < 16; ++attempt) {
                std::array<std::uint8_t, 8> rnd{};
                if (!crypto::random_bytes(rnd)) return hop_interval_;
                std::uint64_t v = 0;
                for (auto b : rnd) v = (v << 8) | b;
                if (v < limit) return hop_interval_ + std::chrono::milliseconds(static_cast<std::int64_t>(v % span));
            }
            return hop_interval_;
        }

        auto total_hop_ports() const noexcept -> std::uint64_t {
            std::uint64_t total=0;
            for (auto [lo,hi] : hop_ranges_) total+=static_cast<std::uint64_t>(hi-lo)+1;
            return total;
        }
        auto port_at(std::uint64_t idx) const noexcept -> std::uint16_t {
            for (auto [lo,hi] : hop_ranges_) {
                auto span=static_cast<std::uint64_t>(hi-lo)+1;
                if (idx<span) return static_cast<std::uint16_t>(lo+idx);
                idx-=span;
            }
            return primary_port_;
        }
        auto pick_hop_port() noexcept -> std::uint16_t {
            auto total=total_hop_ports();
            if (!total) return primary_port_;
            std::array<std::uint8_t,4> rnd{};
            std::uint32_t v=0;
            if (crypto::random_bytes(rnd)) v=(std::uint32_t{rnd[0]}<<24)|(std::uint32_t{rnd[1]}<<16)|(std::uint32_t{rnd[2]}<<8)|rnd[3];
            auto chosen=port_at(v%total);
            if (total>1 && chosen==active_port_) chosen=port_at((v+1)%total);
            return chosen;
        }
        auto in_hop_set(std::uint16_t p) const noexcept -> bool {
            if (p==active_port_ || p==primary_port_) return true;
            for (auto [lo,hi] : hop_ranges_) if (p>=lo && p<=hi) return true;
            return false;
        }
    public:
        using Failure=typename Port::Failure;
        SalamanderPort(Port& port,std::optional<std::span<std::uint8_t const>> password) noexcept
            :port_(port),password_(password) {}
        auto configure_hopping(std::uint16_t primary,std::span<std::pair<std::uint16_t,std::uint16_t> const> ranges,
            std::chrono::milliseconds interval,net::DatagramClock::time_point now,
            std::chrono::milliseconds interval_max=std::chrono::milliseconds{0}) -> void {
            if (ranges.empty() || interval.count()<=0) return;
            hop_ranges_.clear();
            hop_ranges_.reserve(ranges.size());
            for (auto [lo,hi] : ranges) if (lo>0 && lo<=hi) hop_ranges_.emplace_back(lo,hi);
            if (hop_ranges_.empty()) return;
            hop_interval_=interval;
            hop_interval_max_=interval_max>=interval ? interval_max : interval;
            primary_port_=primary;
            active_port_=pick_hop_port();
            next_hop_=now+pick_hop_delay();
            hopping_=true;
        }
        [[nodiscard]] auto active_hop_port() const noexcept -> std::uint16_t { return hopping_ ? active_port_ : primary_port_; }
        [[nodiscard]] auto next_hop_time() const noexcept -> net::DatagramClock::time_point { return next_hop_; }
        auto request_stop() noexcept -> void {port_.request_stop();}
        auto stop() noexcept -> void {port_.stop();}
        auto drain() noexcept -> void {port_.drain();}
        auto next_expiry() const noexcept -> net::DatagramDeadline {
            auto inner=port_.next_expiry();
            if (!hopping_) return inner;
            if (!inner || next_hop_<*inner) return next_hop_;
            return inner;
        }
        auto expire(net::DatagramClock::time_point now) -> std::expected<void,Failure> {
            if (hopping_ && now>=next_hop_) {
                active_port_=pick_hop_port();
                next_hop_=now+pick_hop_delay();
            }
            return port_.expire(now);
        }
        auto transmitted(std::uint64_t token,net::DatagramClock::time_point now) -> std::expected<void,Failure> {
            return port_.transmitted(token,now);
        }
        auto mtu_rejected(std::uint64_t token,net::DatagramClock::time_point now) -> std::expected<void,Failure>
            requires requires {port_.mtu_rejected(token,now);} {return port_.mtu_rejected(token,now);}
        auto receive(corosio::endpoint const& peer,std::span<std::uint8_t> bytes,net::DatagramClock::time_point now)
            -> std::expected<void,Failure> {
            auto logical=(hopping_ && in_hop_set(peer.port())) ? corosio::endpoint(peer.address(),primary_port_) : peer;
            if (!password_) return port_.receive(logical,bytes,now);
            if (bytes.size()<8) return {};
            auto salt=std::span<std::uint8_t const,8>(bytes.data(),8);
            auto payload=bytes.subspan(8);
            salamander_transform(payload,*password_,salt);
            return port_.receive(logical,payload,now);
        }
        auto output(std::span<std::uint8_t> bytes,net::DatagramClock::time_point now)
            -> std::expected<std::optional<net::DatagramOutput>,Failure> {
            auto apply_hop=[this,now](std::expected<std::optional<net::DatagramOutput>,Failure>&& res) {
                if (hopping_ && res && *res) {
                    if (now>=next_hop_) { active_port_=pick_hop_port(); next_hop_=now+pick_hop_delay(); }
                    (**res).peer=corosio::endpoint((**res).peer.address(),active_port_);
                }
                return std::move(res);
            };
            if (!password_) return apply_hop(port_.output(bytes,now));
            if (bytes.size()<8) return std::unexpected(Failure{quic::DatagramPortError::invalid_output});
            auto packet=port_.output(bytes.subspan(8),now);
            if (!packet || !*packet) return packet;
            if (!crypto::random_bytes(bytes.first(8))) return std::unexpected(Failure{quic::DatagramPortError::random});
            auto salt=std::span<std::uint8_t const,8>(bytes.data(),8);
            salamander_transform(bytes.subspan(8,(**packet).size),*password_,salt);
            (**packet).size+=8;
            return apply_hop(std::move(packet));
        }
        auto output_batch(std::span<std::uint8_t> slab,net::DatagramClock::time_point now)
            -> std::expected<std::optional<net::DatagramBatchOutput>,Failure>
            requires requires { port_.output_batch(slab,now); } {
            if (!password_) {
                auto res=port_.output_batch(slab,now);
                if (hopping_ && res && *res) {
                    if (now>=next_hop_) { active_port_=pick_hop_port(); next_hop_=now+pick_hop_delay(); }
                    (**res).peer=corosio::endpoint((**res).peer.address(),active_port_);
                }
                return res;
            }
            auto single=output(slab.first(std::min<std::size_t>(slab.size(),1500)),now);
            if (!single) return std::unexpected(std::move(single.error()));
            if (!*single) return std::optional<net::DatagramBatchOutput>{};
            auto const& p=**single;
            return net::DatagramBatchOutput{p.peer,p.size,static_cast<std::uint16_t>(p.size),p.token,p.mtu_probe,p.mtu_recoverable};
        }
    };
}
