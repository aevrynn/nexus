// Orthogonal Xray-compatible UDP FinalMask codecs (dtls/srtp/utp/wechat-video/wireguard/dns, salamander, noise)
// and zero-allocation FinalMaskDatagramPort<Port> adapter for net::DatagramDriver.
export module net.finalmask_udp;
import std;
import containers.flat_hash_map;
import containers.swiss_group;
import crypto;
import corosio;
import net.datagram_driver;
export import net.finalmask_config;

export namespace net::finalmask {
    namespace udp_detail {
        inline auto random_u16() noexcept -> std::uint16_t {
            std::array<std::uint8_t, 2> b{};
            (void)crypto::random_bytes(b);
            return static_cast<std::uint16_t>((std::uint16_t{b[0]} << 8) | b[1]);
        }
        inline auto random_u32() noexcept -> std::uint32_t {
            std::array<std::uint8_t, 4> b{};
            (void)crypto::random_bytes(b);
            return (std::uint32_t{b[0]} << 24) | (std::uint32_t{b[1]} << 16) |
                   (std::uint32_t{b[2]} << 8) | std::uint32_t{b[3]};
        }
        inline auto random_in_range(Range r) noexcept -> std::uint32_t {
            if (r.to <= r.from) return r.from;
            auto span = static_cast<std::uint64_t>(r.to - r.from) + 1u;
            return r.from + static_cast<std::uint32_t>(random_u32() % span);
        }
        inline auto encode_dns_qname(std::string_view domain) -> std::vector<std::uint8_t> {
            if (domain.empty()) domain = "www.baidu.com";
            std::vector<std::uint8_t> out;
            out.reserve(domain.size() + 2u);
            std::size_t pos = 0;
            while (pos < domain.size()) {
                auto dot = domain.find('.', pos);
                auto label = dot == std::string_view::npos ? domain.substr(pos) : domain.substr(pos, dot - pos);
                if (!label.empty() && label.size() <= 63) {
                    out.push_back(static_cast<std::uint8_t>(label.size()));
                    out.insert(out.end(), label.begin(), label.end());
                }
                if (dot == std::string_view::npos) break;
                pos = dot + 1;
            }
            out.push_back(0);
            return out;
        }
    }

    // Exact Xray-core mkcp/header codecs: dtls(13B), srtp(4B), utp(4B), wechat-video(13B), wireguard(4B), dns(12+qname+4B).
    class UdpHeaderCodec {
        UdpHeaderKind kind_ = UdpHeaderKind::dtls;
        std::uint16_t epoch_ = 0;
        std::uint16_t dtls_len_ = 0;
        std::uint16_t srtp_header_ = 0;
        std::uint16_t srtp_number_ = 0;
        std::uint16_t utp_conn_id_ = 0;
        std::uint32_t seq_ = 0;
        std::vector<std::uint8_t> dns_template_;

    public:
        explicit UdpHeaderCodec(UdpHeaderConfig const& cfg) : kind_(cfg.kind) {
            epoch_ = udp_detail::random_u16();
            dtls_len_ = udp_detail::random_u16() % 100u;
            srtp_header_ = udp_detail::random_u16();
            srtp_number_ = udp_detail::random_u16();
            utp_conn_id_ = udp_detail::random_u16();
            seq_ = udp_detail::random_u32();
            if (kind_ == UdpHeaderKind::dns) {
                auto qname = udp_detail::encode_dns_qname(cfg.dns_domain);
                dns_template_.reserve(12u + qname.size() + 4u);
                // 2B txid (filled per packet), flags 0x0100, qdcount=1, an=0, ns=0, ar=0
                constexpr std::array<std::uint8_t, 12> kFixed{0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
                dns_template_.insert(dns_template_.end(), kFixed.begin(), kFixed.end());
                dns_template_.insert(dns_template_.end(), qname.begin(), qname.end());
                // QTYPE=A (0x0001), QCLASS=IN (0x0001)
                dns_template_.push_back(0x00); dns_template_.push_back(0x01);
                dns_template_.push_back(0x00); dns_template_.push_back(0x01);
            }
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t {
            switch (kind_) {
            case UdpHeaderKind::dtls: return 13;
            case UdpHeaderKind::srtp: return 4;
            case UdpHeaderKind::utp: return 4;
            case UdpHeaderKind::wechat_video: return 13;
            case UdpHeaderKind::wireguard: return 4;
            case UdpHeaderKind::dns: return dns_template_.size();
            }
            return 0;
        }

        auto write(std::span<std::uint8_t> dst) noexcept -> void {
            auto const n = size();
            if (dst.size() < n) return;
            switch (kind_) {
            case UdpHeaderKind::dtls: {
                // Xray dtls.go: [23, 254, 253, epoch(2BE), 0, 0, seq(4BE)++, len(2BE) (+=17, >100 -=50)]
                dst[0] = 23; dst[1] = 254; dst[2] = 253;
                dst[3] = static_cast<std::uint8_t>(epoch_ >> 8);
                dst[4] = static_cast<std::uint8_t>(epoch_ & 0xffu);
                dst[5] = 0; dst[6] = 0;
                auto s = seq_++;
                dst[7] = static_cast<std::uint8_t>((s >> 24) & 0xffu);
                dst[8] = static_cast<std::uint8_t>((s >> 16) & 0xffu);
                dst[9] = static_cast<std::uint8_t>((s >> 8) & 0xffu);
                dst[10] = static_cast<std::uint8_t>(s & 0xffu);
                dtls_len_ = static_cast<std::uint16_t>(dtls_len_ + 17u);
                if (dtls_len_ > 100u) dtls_len_ = static_cast<std::uint16_t>(dtls_len_ - 50u);
                dst[11] = static_cast<std::uint8_t>(dtls_len_ >> 8);
                dst[12] = static_cast<std::uint8_t>(dtls_len_ & 0xffu);
                break;
            }
            case UdpHeaderKind::srtp: {
                auto num = ++srtp_number_;
                dst[0] = static_cast<std::uint8_t>(srtp_header_ >> 8);
                dst[1] = static_cast<std::uint8_t>(srtp_header_ & 0xffu);
                dst[2] = static_cast<std::uint8_t>(num >> 8);
                dst[3] = static_cast<std::uint8_t>(num & 0xffu);
                break;
            }
            case UdpHeaderKind::utp: {
                dst[0] = static_cast<std::uint8_t>(utp_conn_id_ >> 8);
                dst[1] = static_cast<std::uint8_t>(utp_conn_id_ & 0xffu);
                dst[2] = 1; // ST_DATA
                dst[3] = 0; // extension
                break;
            }
            case UdpHeaderKind::wechat_video: {
                auto sn = ++seq_;
                dst[0] = 0xa1; dst[1] = 0x08;
                dst[2] = static_cast<std::uint8_t>((sn >> 24) & 0xffu);
                dst[3] = static_cast<std::uint8_t>((sn >> 16) & 0xffu);
                dst[4] = static_cast<std::uint8_t>((sn >> 8) & 0xffu);
                dst[5] = static_cast<std::uint8_t>(sn & 0xffu);
                dst[6] = 0x00; dst[7] = 0x10; dst[8] = 0x11;
                dst[9] = 0x18; dst[10] = 0x30; dst[11] = 0x22; dst[12] = 0x30;
                break;
            }
            case UdpHeaderKind::wireguard: {
                dst[0] = 0x04; dst[1] = 0x00; dst[2] = 0x00; dst[3] = 0x00;
                break;
            }
            case UdpHeaderKind::dns: {
                std::copy(dns_template_.begin(), dns_template_.end(), dst.begin());
                auto txid = udp_detail::random_u16();
                dst[0] = static_cast<std::uint8_t>(txid >> 8);
                dst[1] = static_cast<std::uint8_t>(txid & 0xffu);
                break;
            }
            }
        }
    };

    // Exact Xray-core / Hysteria2 Salamander UDP obfuscator: [8B salt][payload XOR BLAKE2b-256(psk || salt)].
    class UdpSalamanderCodec {
        std::vector<std::uint8_t> key_;
    public:
        static constexpr std::size_t kSaltLen = 8;

        UdpSalamanderCodec() = default;
        explicit UdpSalamanderCodec(std::span<std::uint8_t const> psk) : key_(psk.begin(), psk.end()) {}
        ~UdpSalamanderCodec() { crypto::cleanse(key_); }
        UdpSalamanderCodec(UdpSalamanderCodec const&) = default;
        UdpSalamanderCodec(UdpSalamanderCodec&&) noexcept = default;
        auto operator=(UdpSalamanderCodec const&) -> UdpSalamanderCodec& = default;
        auto operator=(UdpSalamanderCodec&&) noexcept -> UdpSalamanderCodec& = default;

        static auto xor_stream(std::span<std::uint8_t> payload, std::span<std::uint8_t const> psk,
            std::span<std::uint8_t const, kSaltLen> salt) noexcept -> void {
            std::array<std::uint8_t, 32> mask{};
            crypto::blake2b_256_parts(mask, psk, salt);
            for (std::size_t i = 0; i < payload.size(); ++i) payload[i] ^= mask[i & 31u];
            crypto::cleanse(mask);
        }

        [[nodiscard]] auto encode(std::span<std::uint8_t const> plain, std::vector<std::uint8_t>& out) const -> bool {
            if (key_.size() < 4) return false;
            std::array<std::uint8_t, kSaltLen> salt{};
            if (!crypto::random_bytes(salt)) return false;
            out.resize(kSaltLen + plain.size());
            std::copy(salt.begin(), salt.end(), out.begin());
            std::copy(plain.begin(), plain.end(), out.begin() + kSaltLen);
            xor_stream(std::span(out).subspan(kSaltLen), key_, salt);
            return true;
        }

        [[nodiscard]] auto decode(std::span<std::uint8_t const> wire, std::vector<std::uint8_t>& out) const -> bool {
            if (key_.size() < 4 || wire.size() < kSaltLen) return false;
            std::array<std::uint8_t, kSaltLen> salt{};
            std::copy_n(wire.begin(), kSaltLen, salt.begin());
            auto body = wire.subspan(kSaltLen);
            out.assign(body.begin(), body.end());
            xor_stream(out, key_, salt);
            return true;
        }
    };

    class UdpNoiseGenerator {
        struct PeerKey {
            std::array<std::uint8_t, 16> addr{}; std::uint16_t port = 0; std::uint8_t fam = 4;
            auto operator==(PeerKey const&) const noexcept -> bool = default;
        };
        struct PeerKeyHash {
            auto operator()(PeerKey const& k) const noexcept -> std::size_t {
                std::uint64_t a = 0, b = 0; std::memcpy(&a, k.addr.data(), 8);
                if (k.fam == 6) std::memcpy(&b, k.addr.data() + 8, 8);
                return static_cast<std::size_t>(containers::mul_mix64(a ^ ((std::uint64_t{k.fam} << 16) | k.port), b ^ 0x9e3779b97f4a7c15ull));
            }
        };
        static auto make_key(corosio::endpoint const& ep) noexcept -> PeerKey {
            PeerKey k{}; k.port = ep.port();
            if (ep.is_v6()) { k.fam = 6; k.addr = ep.address().to_v6().to_bytes(); }
            else { auto b = ep.address().to_v4().to_bytes(); std::copy(b.begin(), b.end(), k.addr.begin()); }
            return k;
        }
        struct PeerState { std::chrono::steady_clock::time_point last_reset{}; std::chrono::seconds next_reset_interval{0}; };
        UdpNoiseConfig cfg_;
        std::chrono::steady_clock::time_point last_reset_{};
        std::chrono::seconds next_reset_interval_{0};
        bool sent_initial_ = false;
        containers::FlatHashMap<PeerKey, PeerState, PeerKeyHash> peers_;
        std::deque<PeerKey> peer_fifo_;

        auto make_packets() const -> std::vector<std::vector<std::uint8_t>> {
            std::vector<std::vector<std::uint8_t>> pkts;
            pkts.reserve(cfg_.items.size());
            for (auto const& item : cfg_.items) {
                if (!item.fixed.empty()) { pkts.push_back(item.fixed); continue; }
                if (item.rand_len.to == 0) continue;
                auto len = udp_detail::random_in_range(item.rand_len);
                if (len == 0) continue;
                std::vector<std::uint8_t> pkt(len); (void)crypto::random_bytes(pkt);
                if (item.byte_min > 0 || item.byte_max < 255) {
                    auto lo = std::min(item.byte_min, item.byte_max), hi = std::max(item.byte_min, item.byte_max);
                    auto span = static_cast<unsigned>(hi - lo) + 1u;
                    for (auto& b : pkt) b = static_cast<std::uint8_t>(lo + (b % span));
                }
                pkts.push_back(std::move(pkt));
            }
            return pkts;
        }
    public:
        explicit UdpNoiseGenerator(UdpNoiseConfig cfg) : cfg_(std::move(cfg)) {}
        [[nodiscard]] auto should_emit(std::chrono::steady_clock::time_point now) noexcept -> bool {
            if (cfg_.items.empty()) return false;
            if (!sent_initial_) return true;
            return cfg_.reset_seconds.to != 0 && now >= last_reset_ + next_reset_interval_;
        }
        auto generate(std::chrono::steady_clock::time_point now) -> std::vector<std::vector<std::uint8_t>> {
            if (!should_emit(now)) return {};
            auto pkts = make_packets();
            sent_initial_ = true; last_reset_ = now;
            next_reset_interval_ = std::chrono::seconds(udp_detail::random_in_range(cfg_.reset_seconds));
            return pkts;
        }
        auto generate_for(corosio::endpoint const& peer, std::chrono::steady_clock::time_point now)
            -> std::vector<std::vector<std::uint8_t>> {
            if (cfg_.items.empty()) return {};
            auto const key = make_key(peer);
            if (auto it = peers_.find(key); it != peers_.end()) {
                auto& st = it->second;
                if (cfg_.reset_seconds.to == 0 || now < st.last_reset + st.next_reset_interval) return {};
                st.last_reset = now; st.next_reset_interval = std::chrono::seconds(udp_detail::random_in_range(cfg_.reset_seconds));
                return make_packets();
            }
            if (peers_.size() >= 1024 && !peer_fifo_.empty()) { peers_.erase(peer_fifo_.front()); peer_fifo_.pop_front(); }
            peers_.emplace(key, PeerState{now, std::chrono::seconds(udp_detail::random_in_range(cfg_.reset_seconds))});
            peer_fifo_.push_back(key);
            return make_packets();
        }
    };

    // Ordered UDP FinalMask pipeline: entries[0] = innermost, entries[N-1] = outermost (Xray-core convention).
    class UdpMaskPipeline {
        struct Stage {
            UdpMaskKind kind;
            std::optional<UdpHeaderCodec> header;
            std::optional<UdpSalamanderCodec> salamander;
            std::optional<UdpNoiseGenerator> noise;
        };
        std::vector<Stage> stages_;
        std::size_t overhead_ = 0;
        mutable std::vector<std::uint8_t> scratch_a_, scratch_b_;

    public:
        [[nodiscard]] static auto create(std::span<UdpMaskEntry const> entries)
            -> std::expected<UdpMaskPipeline, std::string> {
            UdpMaskPipeline pipe;
            pipe.stages_.reserve(entries.size());
            for (auto const& e : entries) {
                if (e.kind == UdpMaskKind::header) {
                    UdpHeaderCodec codec(e.header);
                    pipe.overhead_ += codec.size();
                    pipe.stages_.push_back(Stage{e.kind, std::move(codec), std::nullopt, std::nullopt});
                } else if (e.kind == UdpMaskKind::salamander) {
                    if (e.salamander.password.size() < 4)
                        return std::unexpected("UDP salamander password must be at least 4 bytes");
                    auto psk = std::span<std::uint8_t const>(
                        reinterpret_cast<std::uint8_t const*>(e.salamander.password.data()), e.salamander.password.size());
                    pipe.overhead_ += UdpSalamanderCodec::kSaltLen;
                    pipe.stages_.push_back(Stage{e.kind, std::nullopt, UdpSalamanderCodec(psk), std::nullopt});
                } else {
                    pipe.stages_.push_back(Stage{e.kind, std::nullopt, std::nullopt, UdpNoiseGenerator(e.noise)});
                }
            }
            return pipe;
        }

        [[nodiscard]] auto empty() const noexcept -> bool { return stages_.empty(); }
        [[nodiscard]] auto overhead_bytes() const noexcept -> std::size_t { return overhead_; }

        auto collect_noise_packets_for(corosio::endpoint const& peer, std::chrono::steady_clock::time_point now)
            -> std::vector<std::vector<std::uint8_t>> {
            std::vector<std::vector<std::uint8_t>> result;
            for (std::size_t idx = 0; idx < stages_.size(); ++idx) {
                if (stages_[idx].kind != UdpMaskKind::noise || !stages_[idx].noise) continue;
                auto raw_pkts = stages_[idx].noise->generate_for(peer, now);
                for (auto& pkt : raw_pkts) {
                    std::vector<std::uint8_t> cur = std::move(pkt);
                    std::vector<std::uint8_t> next;
                    bool ok = true;
                    for (std::size_t j = idx + 1; j < stages_.size(); ++j) {
                        if (!encode_stage(stages_[j], cur, next)) { ok = false; break; }
                        cur.swap(next);
                    }
                    if (ok && !cur.empty()) result.push_back(std::move(cur));
                }
            }
            return result;
        }

        // Emits decoy noise packets (if due), wrapped through all outer stages above the noise stage!
        auto collect_noise_packets(std::chrono::steady_clock::time_point now) -> std::vector<std::vector<std::uint8_t>> {
            std::vector<std::vector<std::uint8_t>> result;
            for (std::size_t idx = 0; idx < stages_.size(); ++idx) {
                if (stages_[idx].kind != UdpMaskKind::noise || !stages_[idx].noise) continue;
                auto raw_pkts = stages_[idx].noise->generate(now);
                for (auto& pkt : raw_pkts) {
                    std::vector<std::uint8_t> cur = std::move(pkt);
                    std::vector<std::uint8_t> next;
                    bool ok = true;
                    for (std::size_t j = idx + 1; j < stages_.size(); ++j) {
                        if (!encode_stage(stages_[j], cur, next)) { ok = false; break; }
                        cur.swap(next);
                    }
                    if (ok && !cur.empty()) result.push_back(std::move(cur));
                }
            }
            return result;
        }

        [[nodiscard]] auto encode(std::span<std::uint8_t const> payload, std::vector<std::uint8_t>& out) -> bool {
            if (stages_.empty()) { out.assign(payload.begin(), payload.end()); return true; }
            scratch_a_.assign(payload.begin(), payload.end());
            for (auto& stage : stages_) {
                if (stage.kind == UdpMaskKind::noise) continue;
                if (!encode_stage(stage, scratch_a_, scratch_b_)) return false;
                scratch_a_.swap(scratch_b_);
            }
            out.assign(scratch_a_.begin(), scratch_a_.end());
            return true;
        }

        [[nodiscard]] auto decode(std::span<std::uint8_t const> wire, std::vector<std::uint8_t>& out) const -> bool {
            if (stages_.empty()) { out.assign(wire.begin(), wire.end()); return true; }
            scratch_a_.assign(wire.begin(), wire.end());
            for (std::size_t i = stages_.size(); i-- > 0;) {
                auto const& stage = stages_[i];
                if (stage.kind == UdpMaskKind::noise) continue;
                if (stage.kind == UdpMaskKind::header && stage.header) {
                    auto const hlen = stage.header->size();
                    if (scratch_a_.size() < hlen) return false;
                    scratch_b_.assign(scratch_a_.begin() + static_cast<std::ptrdiff_t>(hlen), scratch_a_.end());
                    scratch_a_.swap(scratch_b_);
                } else if (stage.kind == UdpMaskKind::salamander && stage.salamander) {
                    if (!stage.salamander->decode(scratch_a_, scratch_b_)) return false;
                    scratch_a_.swap(scratch_b_);
                }
            }
            out.assign(scratch_a_.begin(), scratch_a_.end());
            return true;
        }

    private:
        static auto encode_stage(Stage& stage, std::span<std::uint8_t const> in, std::vector<std::uint8_t>& out) -> bool {
            if (stage.kind == UdpMaskKind::header && stage.header) {
                auto const hlen = stage.header->size();
                out.resize(hlen + in.size());
                stage.header->write(std::span(out).first(hlen));
                std::copy(in.begin(), in.end(), out.begin() + static_cast<std::ptrdiff_t>(hlen));
                return true;
            }
            if (stage.kind == UdpMaskKind::salamander && stage.salamander) {
                return stage.salamander->encode(in, out);
            }
            out.assign(in.begin(), in.end());
            return true;
        }
    };

    // Zero-allocation orthogonal adapter wrapping any net::DatagramDriver Port with a UdpMaskPipeline.
    template<class Port>
    class FinalMaskDatagramPort {
        struct QueuedPacket {
            corosio::endpoint peer{};
            std::vector<std::uint8_t> data;
            std::uint64_t token = 0;
            bool mtu_probe = false;
            bool mtu_recoverable = false;
        };
        Port& port_;
        UdpMaskPipeline& pipeline_;
        std::vector<std::uint8_t> scratch_;
        std::deque<QueuedPacket> pending_out_;
        static constexpr std::uint64_t kNoiseToken = ~std::uint64_t{0};

    public:
        using Failure = typename Port::Failure;
        FinalMaskDatagramPort(Port& port, UdpMaskPipeline& pipeline) noexcept : port_(port), pipeline_(pipeline) {}

        auto request_stop() noexcept -> void { port_.request_stop(); }
        auto stop() noexcept -> void { port_.stop(); }
        auto drain() noexcept -> void { port_.drain(); }
        auto next_expiry() const noexcept -> net::DatagramDeadline { return port_.next_expiry(); }
        auto expire(net::DatagramClock::time_point now) -> std::expected<void, Failure> { return port_.expire(now); }

        auto transmitted(std::uint64_t token, net::DatagramClock::time_point now) -> std::expected<void, Failure> {
            if (token == kNoiseToken) return {};
            return port_.transmitted(token, now);
        }

        auto mtu_rejected(std::uint64_t token, net::DatagramClock::time_point now) -> std::expected<void, Failure>
            requires requires(Port& p) { p.mtu_rejected(token, now); } {
            if (token == kNoiseToken) return {};
            return port_.mtu_rejected(token, now);
        }

        auto receive(corosio::endpoint const& peer, std::span<std::uint8_t const> packet,
            net::DatagramClock::time_point now) -> std::expected<void, Failure> {
            if (pipeline_.empty()) return port_.receive(peer, packet, now);
            if (!pipeline_.decode(packet, scratch_)) return {};
            return port_.receive(peer, scratch_, now);
        }

        auto output(std::span<std::uint8_t> buf, net::DatagramClock::time_point now)
            -> std::expected<std::optional<net::DatagramOutput>, Failure> {
            while (!pending_out_.empty()) {
                auto q = std::move(pending_out_.front());
                pending_out_.pop_front();
                if (q.data.size() <= buf.size()) {
                    std::copy(q.data.begin(), q.data.end(), buf.begin());
                    return net::DatagramOutput{q.peer, q.data.size(), q.token, q.mtu_probe, q.mtu_recoverable};
                }
            }
            auto const overhead = pipeline_.overhead_bytes();
            if (buf.size() <= overhead) return std::optional<net::DatagramOutput>{};
            auto inner = port_.output(buf.first(buf.size() - overhead), now);
            if (!inner || !*inner) return inner;
            auto const peer = (*inner)->peer;
            auto noise = pipeline_.collect_noise_packets_for(peer, now);
            if (!pipeline_.empty()) {
                if (!pipeline_.encode(buf.first((*inner)->size), scratch_) || scratch_.size() > buf.size())
                    return std::optional<net::DatagramOutput>{};
            } else {
                scratch_.assign(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>((*inner)->size));
            }
            if (!noise.empty()) {
                for (auto& n : noise) {
                    if (n.size() <= buf.size())
                        pending_out_.push_back(QueuedPacket{peer, std::move(n), kNoiseToken, false, false});
                }
                if (!pending_out_.empty()) {
                    pending_out_.push_back(QueuedPacket{peer, scratch_, (*inner)->token, (*inner)->mtu_probe, (*inner)->mtu_recoverable});
                    auto first = std::move(pending_out_.front());
                    pending_out_.pop_front();
                    std::copy(first.data.begin(), first.data.end(), buf.begin());
                    return net::DatagramOutput{first.peer, first.data.size(), first.token, first.mtu_probe, first.mtu_recoverable};
                }
            }
            std::copy(scratch_.begin(), scratch_.end(), buf.begin());
            (*inner)->size = scratch_.size();
            return inner;
        }

        auto output_batch(std::span<std::uint8_t> buf, net::DatagramClock::time_point now)
            -> std::expected<std::optional<net::DatagramBatchOutput>, Failure>
            requires requires(Port& p) { p.output_batch(buf, now); } {
            if (pipeline_.empty()) return port_.output_batch(buf, now);
            auto single = output(buf.first(std::min<std::size_t>(buf.size(), 1500u)), now);
            if (!single) return std::unexpected(std::move(single.error()));
            if (!*single) return std::optional<net::DatagramBatchOutput>{};
            auto const& p = **single;
            return net::DatagramBatchOutput{p.peer, p.size, static_cast<std::uint16_t>(p.size), p.token, p.mtu_probe, p.mtu_recoverable};
        }
    };
}
