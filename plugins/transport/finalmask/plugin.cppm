module;
#include <nexus/protocol_datagram_transform.h>
export module plugin.finalmask;
import std;
import plugin.finalmask.udp_config;
import plugin.sdk.bytes;

namespace {
    using namespace nexus::finalmask;
        auto random_u16(nx_key_services_v1 const& crypto) noexcept -> std::uint16_t {
            std::array<std::uint8_t, 2> b{};
            (void)crypto.host->secure_random(b.data(), b.size());
            return static_cast<std::uint16_t>((std::uint16_t{b[0]} << 8) | b[1]);
        }
        auto random_u32(nx_key_services_v1 const& crypto) noexcept -> std::uint32_t {
            std::array<std::uint8_t, 4> b{};
            (void)crypto.host->secure_random(b.data(), b.size());
            return (std::uint32_t{b[0]} << 24) | (std::uint32_t{b[1]} << 16) |
                   (std::uint32_t{b[2]} << 8) | std::uint32_t{b[3]};
        }
        auto random_in_range(nx_key_services_v1 const& crypto, Range r) noexcept -> std::uint32_t {
            if (r.to <= r.from) return r.from;
            auto span = static_cast<std::uint64_t>(r.to - r.from) + 1u;
            return r.from + static_cast<std::uint32_t>(random_u32(crypto) % span);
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
        explicit UdpHeaderCodec(nx_key_services_v1 const& crypto, UdpHeaderConfig const& cfg) : kind_(cfg.kind) {
            epoch_ = random_u16(crypto);
            dtls_len_ = random_u16(crypto) % 100u;
            srtp_header_ = random_u16(crypto);
            srtp_number_ = random_u16(crypto);
            utp_conn_id_ = random_u16(crypto);
            seq_ = random_u32(crypto);
            if (kind_ == UdpHeaderKind::dns) {
                auto qname = encode_dns_qname(cfg.dns_domain);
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

        auto write(nx_key_services_v1 const& crypto, std::span<std::uint8_t> dst) noexcept -> void {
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
                auto txid = random_u16(crypto);
                dst[0] = static_cast<std::uint8_t>(txid >> 8);
                dst[1] = static_cast<std::uint8_t>(txid & 0xffu);
                break;
            }
            }
        }
    };


    struct Peer {
        std::array<std::uint8_t, 16> ip{};
        std::uint32_t scope{};
        std::uint16_t port{};
        std::uint8_t family{};
        auto operator==(Peer const&) const noexcept -> bool = default;
    };

    auto peer_key(nx_socket_address const& address) noexcept -> Peer {
        Peer key{.scope = address.scope_id, .port = address.port, .family = address.ip.family};
        std::copy_n(address.ip.bytes, key.family == 4 ? 4 : 16, key.ip.begin());
        return key;
    }

    struct PeerHash {
        auto operator()(Peer const& peer) const noexcept -> std::size_t {
            std::uint64_t first = 0, second = 0;
            std::memcpy(&first, peer.ip.data(), 8);
            std::memcpy(&second, peer.ip.data() + 8, 8);
            auto value = first ^ std::rotl(second, 17) ^ std::uint64_t(peer.scope) * 0x9e3779b97f4a7c15ull;
            return std::hash<std::uint64_t>{}(value ^ (std::uint64_t(peer.port) << 16) ^ peer.family);
        }
    };

    class Noise {
        UdpNoiseConfig const& profile_;
        std::unordered_map<Peer, std::uint64_t, PeerHash> peers_;
        std::deque<Peer> insertion_order_;

    public:
        explicit Noise(UdpNoiseConfig const& profile) noexcept : profile_(profile) {}

        auto ready(nx_key_services_v1 const& crypto, Peer const& peer, std::uint64_t now) -> bool {
            auto next = random_in_range(crypto, profile_.reset_seconds) * std::uint64_t{1000000000};
            auto at = profile_.reset_seconds.to ? now + std::min(next, UINT64_MAX - now) : UINT64_MAX;
            auto current = peers_.find(peer);
            if (current != peers_.end()) {
                if (now < current->second) return false;
                current->second = at;
                return true;
            }
            if (peers_.size() == 1024) {
                peers_.erase(insertion_order_.front());
                insertion_order_.pop_front();
            }
            insertion_order_.push_back(peer);
            try { peers_.emplace(peer, at); }
            catch (...) { insertion_order_.pop_back(); throw; }
            return true;
        }

        auto items() const noexcept -> std::span<UdpNoiseItem const> { return profile_.items; }
    };

    class UdpPort {
        static constexpr std::size_t salt_bytes = 8;
        struct Stage {
            UdpMaskEntry const* config;
            std::optional<UdpHeaderCodec> header;
            std::optional<Noise> noise;
        };
        UdpProfile const& profile_;
        std::vector<Stage> stages_;

        auto apply_salamander(nx_buffer& packet, UdpMaskEntry const& config, std::uint8_t const* salt) const noexcept -> bool {
            auto const& key = config.salamander.password;
            std::array<std::uint8_t, 32> mask;
            nexus::bytes::Wipe wipe{mask};
            if (profile_.crypto->blake2b_256({key.data(), key.size()}, {salt, salt_bytes}, mask.data()) != NX_READY)
                return false;
            auto data = std::span(nx_buffer_data(&packet), packet.length);
            for (std::size_t i = 0; i < data.size(); ++i) data[i] ^= mask[i & 31];
            return true;
        }

    public:
        explicit UdpPort(UdpProfile const& profile) : profile_(profile) {
            stages_.reserve(profile.stages.size());
            for (auto const& config : profile.stages) {
                auto& stage = stages_.emplace_back(Stage{.config = &config});
                if (config.kind == UdpMaskKind::header) stage.header.emplace(*profile.crypto, config.header);
                else if (config.kind == UdpMaskKind::noise) stage.noise.emplace(config.noise);
            }
        }

        auto encode(nx_buffer& buffer, std::size_t first = 0) noexcept -> bool {
            for (auto& stage : std::span(stages_).subspan(first)) {
                if (stage.header) {
                    auto len = stage.header->size();
                    auto* bytes = nx_buffer_prepend(&buffer, len);
                    if (!bytes) return false;
                    stage.header->write(*profile_.crypto, {bytes, len});
                } else if (stage.config->kind == UdpMaskKind::salamander) {
                    std::array<std::uint8_t, salt_bytes> salt;
                    if (nx_buffer_headroom(&buffer) < salt.size() ||
                        profile_.crypto->host->secure_random(salt.data(), salt.size()) != NX_READY ||
                        !apply_salamander(buffer, *stage.config, salt.data())) return false;
                    std::memcpy(nx_buffer_prepend(&buffer, salt.size()), salt.data(), salt.size());
                }
            }
            return true;
        }

        auto decode(nx_buffer& buffer) const noexcept -> bool {
            for (auto const& stage : stages_ | std::views::reverse) {
                if (stage.header) {
                    if (!nx_buffer_consume(&buffer, stage.header->size())) return false;
                } else if (stage.config->kind == UdpMaskKind::salamander) {
                    auto* salt = nx_buffer_data(&buffer);
                    if (!nx_buffer_consume(&buffer, salt_bytes) || !apply_salamander(buffer, *stage.config, salt))
                        return false;
                }
            }
            return true;
        }

        auto emit(nx_socket_address const& address, std::uint64_t now, nx_datagram_emit write, void* context) -> void {
            auto const& crypto = *profile_.crypto;
            auto peer = peer_key(address);
            std::array<std::uint8_t, 1700> scratch;
            for (std::size_t i = 0; i < stages_.size(); ++i) {
                auto& noise = stages_[i].noise;
                if (!noise || !noise->ready(crypto, peer, now)) continue;
                for (auto const& item : noise->items()) {
                    auto length = item.fixed.empty() ? random_in_range(crypto, item.rand_len) : item.fixed.size();
                    if (!length) continue;
                    nx_buffer packet{scratch.data(), scratch.size(), profile_.headroom, length};
                    auto bytes = std::span(nx_buffer_data(&packet), length);
                    if (item.fixed.empty()) {
                        if (crypto.host->secure_random(bytes.data(), bytes.size()) != NX_READY) continue;
                        if (item.byte_min > 0 || item.byte_max < 255) {
                            auto range = unsigned(item.byte_max - item.byte_min) + 1;
                            for (auto& byte : bytes) byte = static_cast<std::uint8_t>(item.byte_min + byte % range);
                        }
                    } else std::ranges::copy(item.fixed, bytes.begin());
                    if (encode(packet, i + 1)) {
                        auto delay = std::uint64_t(random_in_range(crypto, item.delay_ms)) * 1000000;
                        if (!write(context, nx_buffer_data(&packet), packet.length, delay)) return;
                    }
                }
            }
        }
    };

    auto configure(nx_key_services_v1 const* crypto, nx_options_v1 const* options, nx_datagram_transform_plan* plan)
        noexcept -> void* {
        if (!plan) return nullptr;
        try {
            auto profile = udp_profile(crypto, options);
            if (!profile) return nullptr;
            *plan = {.headroom = profile->headroom, .flags = profile->noise ? NX_DATAGRAM_TRANSFORM_NOISE : 0u};
            return profile.release();
        } catch (...) { return nullptr; }
    }

    auto release(void* profile) noexcept -> void { delete static_cast<UdpProfile*>(profile); }

    auto open(void const* profile) noexcept -> void* {
        if (!profile) return nullptr;
        try { return new UdpPort(*static_cast<UdpProfile const*>(profile)); }
        catch (...) { return nullptr; }
    }

    auto close(void* instance) noexcept -> void { delete static_cast<UdpPort*>(instance); }

    auto encode(void* instance, nx_buffer* packet) noexcept -> int {
        if (!instance || !nx_buffer_valid(packet)) return -1;
        return static_cast<UdpPort*>(instance)->encode(*packet) ? 0 : -1;
    }

    auto decode(void* instance, nx_buffer* packet) noexcept -> int {
        if (!instance || !nx_buffer_valid(packet)) return -1;
        return static_cast<UdpPort*>(instance)->decode(*packet) ? 0 : 1;
    }

    auto noise(void* instance, nx_socket_address const* peer, std::uint64_t now, nx_datagram_emit write,
               void* context) noexcept -> int {
        if (!instance || !peer || !write || (peer->ip.family != 4 && peer->ip.family != 6)) return -1;
        try { static_cast<UdpPort*>(instance)->emit(*peer, now, write, context); return 0; }
        catch (...) { return -1; }
    }

    constexpr nx_datagram_transform_v1 transform{NX_DATAGRAM_TRANSFORM_ABI, sizeof(nx_datagram_transform_v1),
        configure, release, open, close, encode, decode, noise};
    constexpr nx_extension extensions[]{{NX_DATAGRAM_TRANSFORM_EXTENSION, &transform}};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "finalmask",
    };
}

NX_PLUGIN_ENTRY(finalmask) { return &descriptor; }
