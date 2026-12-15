export module sniff.quic;
import std;
import crypto;
import quic.packet_keys;
import quic.varint;
import sniff.tls;

export namespace sniff {
    inline constexpr std::size_t kDefaultQuicMaxCryptoBytes = 65535;
    inline constexpr std::uint32_t kQuicVersion1 = 0x00000001u;
    inline constexpr std::uint32_t kQuicVersion2 = 0x6b3343cfu;
    inline constexpr std::uint32_t kQuicVersionDraft29 = 0xff00001du;

    // Ultra-fast O(1) pre-check before constructing QuicSniffer on non-QUIC UDP traffic.
    [[nodiscard]] inline auto looks_like_quic_long_header(std::span<std::uint8_t const> datagram) noexcept -> bool {
        if (datagram.size() < 7 || (datagram[0] & 0xc0u) != 0xc0u) return false;
        auto v = (std::uint32_t(datagram[1]) << 24) | (std::uint32_t(datagram[2]) << 16) |
                 (std::uint32_t(datagram[3]) << 8) | datagram[4];
        return v == kQuicVersion1 || v == kQuicVersion2 || v == kQuicVersionDraft29;
    }

    enum class QuicSniffStatus { need_more,matched,not_initial,unsupported,malformed,too_large,authentication_failed };
    struct QuicSniffResult {
        QuicSniffStatus status=QuicSniffStatus::need_more;
        // A visible outer SNI with ECH is not an authenticated inner name.
        std::optional<std::string_view> server_name;
        bool ech_offered=false;
        std::optional<std::string_view> client{};
    };
    // One client Initial packet-number space. Callers bound the number and
    // lifetime of these objects and retain any datagrams needed for replay.
    // The object authenticates before accepting CRYPTO bytes; it does not
    // authenticate the client or make the visible name a trusted identity.
    // max_crypto_bytes == 0 means unbounded (up to the 24-bit TLS handshake ceiling);
    // default 65535 aligns with sing-box / TLS uint16 record ceiling.
    class QuicSniffer {
        static constexpr std::size_t kInlineCapacity = 2048;
        static constexpr std::size_t kInlineWords = kInlineCapacity / 64;
        static constexpr std::size_t kTlsMaxHandshake = (std::size_t{1} << 24) + 4;

        struct FrameStats {
            std::size_t total = 0, non_zero = 0, crypto = 0, ping = 0;
            std::uint64_t first = 0, last = 0;
        };
        struct Extent { std::size_t size; bool initial; };

        std::size_t max_crypto_ = kDefaultQuicMaxCryptoBytes;
        std::size_t capacity_ = kInlineCapacity;
        std::size_t contiguous_ = 0;
        std::size_t received_bytes_ = 0;
        // Intentionally uninitialized inline storage; every read is gated by inline_bits_.
        std::array<std::uint8_t, kInlineCapacity> inline_bytes_;
        std::array<std::uint64_t, kInlineWords> inline_bits_{};
        std::vector<std::uint8_t> dyn_bytes_;
        std::vector<std::uint64_t> dyn_bits_;
        bool using_dyn_ = false;
        quic::PacketKeys cached_keys_;
        std::array<std::uint8_t, 20> dcid_{};
        std::size_t dcid_size_ = 0;
        std::uint32_t version_ = 0;
        std::optional<std::uint64_t> largest_;
        std::optional<std::string> name_, client_;
        bool ech_ = false, finished_ = false, conflicted_ = false;

        [[nodiscard]] auto hard_cap() const noexcept -> std::size_t {
            return max_crypto_ ? max_crypto_ : kTlsMaxHandshake;
        }
        [[nodiscard]] auto bytes_data() noexcept -> std::uint8_t* {
            return using_dyn_ ? dyn_bytes_.data() : inline_bytes_.data();
        }
        [[nodiscard]] auto bytes_data() const noexcept -> std::uint8_t const* {
            return using_dyn_ ? dyn_bytes_.data() : inline_bytes_.data();
        }
        [[nodiscard]] auto bits_data() noexcept -> std::uint64_t* {
            return using_dyn_ ? dyn_bits_.data() : inline_bits_.data();
        }
        [[nodiscard]] auto bits_data() const noexcept -> std::uint64_t const* {
            return using_dyn_ ? dyn_bits_.data() : inline_bits_.data();
        }
        [[nodiscard]] auto bit_test(std::size_t i) const noexcept -> bool {
            return i < capacity_ && ((bits_data()[i >> 6] >> (i & 63u)) & 1u) != 0u;
        }
        auto bit_set(std::size_t i) noexcept -> void {
            bits_data()[i >> 6] |= (std::uint64_t{1} << (i & 63u));
        }
        [[nodiscard]] auto ensure_capacity(std::size_t required) noexcept -> bool;
        [[nodiscard]] auto commit_span(std::size_t offset, std::span<std::uint8_t const> data, bool fresh) noexcept -> bool;
        static auto number(std::uint64_t truncated, unsigned width, std::optional<std::uint64_t> largest) noexcept -> std::uint64_t;
        static auto classify_client(FrameStats const& stats, ClientHelloInfo const& info) noexcept -> std::optional<std::string_view>;
        auto finish_from_body(std::span<std::uint8_t const> body, FrameStats const& stats) -> QuicSniffResult;
        auto inspect(FrameStats const& stats) -> QuicSniffResult;
        [[nodiscard]] auto feed_initial(std::span<std::uint8_t const> datagram, bool has_more) -> QuicSniffResult;
        static auto extent(std::span<std::uint8_t const> data) noexcept -> std::expected<Extent, QuicSniffStatus>;
    public:
        explicit QuicSniffer(std::size_t max_crypto_bytes = kDefaultQuicMaxCryptoBytes) noexcept
            : max_crypto_(max_crypto_bytes) {}
        QuicSniffer(QuicSniffer const&) = delete;
        auto operator=(QuicSniffer const&) -> QuicSniffer& = delete;
        // Accept a UDP datagram, including multiple coalesced long-header
        // packets. Unsupported or unauthenticated input remains unknown.
        [[nodiscard]] auto feed(std::span<std::uint8_t const> datagram) -> QuicSniffResult;
    };
}

module :private;

namespace sniff {
    auto QuicSniffer::ensure_capacity(std::size_t required) noexcept -> bool {
        if (required <= capacity_) return true;
        auto cap = hard_cap();
        if (required > cap) return false;
        // Bound sparse out-of-order offset amplification to actual received CRYPTO bytes.
        std::size_t const sparse_guard = std::max<std::size_t>(16384u,
            received_bytes_ > (cap / 4u) ? cap : received_bytes_ * 4u);
        if (required > contiguous_ && (required - contiguous_) > sparse_guard) return false;
        std::size_t next = capacity_;
        while (next < required) {
            if (next > cap / 2) { next = cap; break; }
            next *= 2;
        }
        if (next < required) next = required;
        std::size_t next_words = (next + 63u) / 64u;
        try {
            if (!using_dyn_) {
                dyn_bytes_.resize(next);
                dyn_bits_.assign(next_words, 0u);
                for (std::size_t w = 0; w < kInlineWords; ++w) {
                    auto mask = inline_bits_[w];
                    if (!mask) continue;
                    dyn_bits_[w] = mask;
                    while (mask) {
                        auto bit = static_cast<std::size_t>(std::countr_zero(mask));
                        auto idx = (w << 6) | bit;
                        dyn_bytes_[idx] = inline_bytes_[idx];
                        mask &= mask - 1u;
                    }
                }
                using_dyn_ = true;
            } else {
                dyn_bytes_.resize(next);
                dyn_bits_.resize(next_words, 0u);
            }
        } catch (std::bad_alloc const&) {
            return false;
        }
        capacity_ = next;
        return true;
    }

    auto QuicSniffer::commit_span(std::size_t offset, std::span<std::uint8_t const> data, bool fresh) noexcept -> bool {
        auto* dst = bytes_data();
        if (fresh) {
            std::copy_n(data.data(), data.size(), dst + offset);
            for (std::size_t i = 0; i < data.size(); ++i) bit_set(offset + i);
            received_bytes_ += data.size();
            return true;
        }
        for (std::size_t i = 0; i < data.size(); ++i) {
            auto idx = offset + i;
            if (bit_test(idx)) {
                if (dst[idx] != data[i]) { conflicted_ = true; cached_keys_.clear(); return false; }
            } else {
                dst[idx] = data[i];
                bit_set(idx);
                ++received_bytes_;
            }
        }
        return true;
    }

    auto QuicSniffer::number(std::uint64_t truncated, unsigned width, std::optional<std::uint64_t> largest) noexcept -> std::uint64_t {
        auto expected = largest ? *largest + 1 : 0;
        auto window = std::uint64_t{1} << (width * 8), half = window / 2, mask = window - 1;
        auto candidate = (expected & ~mask) | truncated;
        if (candidate + half <= expected && candidate <= quic::max_varint - window) candidate += window;
        else if (candidate > expected + half && candidate >= window) candidate -= window;
        return candidate;
    }

    auto QuicSniffer::classify_client(FrameStats const& stats, ClientHelloInfo const& info) noexcept -> std::optional<std::string_view> {
        if (stats.total == 1 && stats.first == 6) return "firefox";
        if (stats.first == 6 && stats.non_zero == 1 && info.safari_quic_hint) return "safari";
        if (stats.last == 6 && stats.non_zero == 1) return "quic-go";
        if (stats.crypto > 1 || stats.ping > 0) return info.quic_go_hint ? std::string_view("quic-go") : std::string_view("chromium");
        return info.client;
    }

    auto QuicSniffer::finish_from_body(std::span<std::uint8_t const> body, FrameStats const& stats) -> QuicSniffResult {
        auto info = inspect_client_hello_body(body);
        if (info.status != TlsStatus::matched) return {QuicSniffStatus::malformed};
        if (info.server_name) name_ = std::string(*info.server_name);
        if (auto client = classify_client(stats, info)) client_ = std::string(*client);
        ech_ = info.ech_offered;
        finished_ = true;
        return {QuicSniffStatus::matched,
            name_ ? std::optional<std::string_view>{*name_} : std::nullopt,
            ech_,
            client_ ? std::optional<std::string_view>{*client_} : std::nullopt};
    }

    auto QuicSniffer::inspect(FrameStats const& stats) -> QuicSniffResult {
        auto const* bits = bits_data();
        while (contiguous_ + 64 <= capacity_ && (contiguous_ & 63u) == 0 && bits[contiguous_ >> 6] == ~std::uint64_t{0})
            contiguous_ += 64;
        while (contiguous_ < capacity_ && bit_test(contiguous_)) ++contiguous_;
        if (contiguous_ < 4) return {};
        auto const* data = bytes_data();
        auto body = (std::size_t(data[1]) << 16) | (std::size_t(data[2]) << 8) | data[3];
        if (data[0] != 1 || !body) return {QuicSniffStatus::malformed};
        auto cap = hard_cap();
        if (cap < 4 || body > cap - 4) return {QuicSniffStatus::too_large};
        if (contiguous_ < body + 4) return {};
        return finish_from_body(std::span(data + 4, body), stats);
    }

    auto QuicSniffer::feed_initial(std::span<std::uint8_t const> datagram, bool has_more) -> QuicSniffResult {
        if (max_crypto_ && datagram.size() > 65535) return {QuicSniffStatus::too_large};
        if (datagram.size() < 7 || (datagram[0] & 0xc0u) != 0xc0u) return {QuicSniffStatus::not_initial};
        auto version = (std::uint32_t(datagram[1]) << 24) | (std::uint32_t(datagram[2]) << 16) |
                       (std::uint32_t(datagram[3]) << 8) | datagram[4];
        if (version != kQuicVersion1 && version != kQuicVersion2 && version != kQuicVersionDraft29)
            return {QuicSniffStatus::unsupported};
        bool const is_v2 = version == kQuicVersion2;
        if ((datagram[0] & 0x30u) != (is_v2 ? 0x10u : 0x00u)) return {QuicSniffStatus::not_initial};
        std::size_t offset = 5;
        auto dcid_size = std::size_t(datagram[offset++]);
        if (!dcid_size || dcid_size > 20 || dcid_size > datagram.size() - offset) return {QuicSniffStatus::malformed};
        auto dcid = datagram.subspan(offset, dcid_size); offset += dcid_size;
        if (offset >= datagram.size()) return {QuicSniffStatus::malformed};
        auto scid_size = std::size_t(datagram[offset++]);
        if (scid_size > 20 || scid_size > datagram.size() - offset) return {QuicSniffStatus::malformed};
        offset += scid_size;
        auto read = [&](std::uint64_t& value) -> bool {
            auto result = quic::read_varint(datagram.subspan(offset));
            if (result.status != quic::VarintStatus::accepted) return false;
            offset += result.consumed; value = result.value; return true;
        };
        std::uint64_t token = 0, length = 0;
        if (!read(token) || token > datagram.size() - offset) return {QuicSniffStatus::malformed};
        offset += static_cast<std::size_t>(token);
        if (!read(length) || length > datagram.size() - offset || length < 20) return {QuicSniffStatus::malformed};
        auto pn_offset = offset; auto end = offset + static_cast<std::size_t>(length);
        if (end - pn_offset < 20) return {QuicSniffStatus::malformed};
        if (dcid_size_ && (version_ != version || dcid_size_ != dcid_size || !std::equal(dcid.begin(), dcid.end(), dcid_.begin())))
            return {QuicSniffStatus::not_initial};

        struct ClearKeysIfUnbound {
            QuicSniffer& self;
            ~ClearKeysIfUnbound() { if (!self.dcid_size_) self.cached_keys_.clear(); }
        } key_guard{*this};

        if (!cached_keys_.ready()) {
            auto secret = quic::derive_client_initial_secret(version, dcid);
            if (!secret) return {QuicSniffStatus::malformed};
            struct EraseSecret { std::array<std::uint8_t, 32>& s; ~EraseSecret() { crypto::cleanse(s); } } erase{*secret};
            auto keyed = is_v2
                ? cached_keys_.reset_v2(quic::PacketSuite::aes128_gcm_sha256, *secret)
                : cached_keys_.reset(quic::PacketSuite::aes128_gcm_sha256, *secret);
            if (!keyed) return {QuicSniffStatus::malformed};
        }

        std::array<std::uint8_t, 16> mask{};
        if (!cached_keys_.mask_to(mask, std::span<std::uint8_t const, 16>(datagram.data() + pn_offset + 4, 16)))
            return {QuicSniffStatus::malformed};
        auto flags = std::uint8_t(datagram[0] ^ (mask[0] & 0x0fu));
        if (flags & 0x0cu) return {QuicSniffStatus::malformed};
        auto pn_size = unsigned((flags & 3u) + 1u);
        if (length < pn_size + 16) return {QuicSniffStatus::malformed};

        auto const header_size = pn_offset + pn_size;
        std::array<std::uint8_t, 512> header_stack;
        std::vector<std::uint8_t> header_heap;
        std::span<std::uint8_t> header;
        if (header_size <= header_stack.size()) {
            header = std::span(header_stack).first(header_size);
        } else {
            header_heap.resize(header_size);
            header = header_heap;
        }
        std::copy_n(datagram.data(), header_size, header.data());
        header[0] = flags;
        std::uint64_t truncated = 0;
        for (unsigned i = 0; i < pn_size; ++i) {
            header[pn_offset + i] ^= mask[i + 1];
            truncated = (truncated << 8) | header[pn_offset + i];
        }
        auto packet = number(truncated, pn_size, largest_);
        auto nonce = quic::packet_nonce(cached_keys_.iv(), packet);
        if (!nonce) return {QuicSniffStatus::malformed};
        auto ciphertext = datagram.subspan(pn_offset + pn_size, end - pn_offset - pn_size);
        auto const plain_size = ciphertext.size() - 16;
        std::array<std::uint8_t, 2048> plain_stack;
        std::vector<std::uint8_t> plain_heap;
        std::span<std::uint8_t> plain;
        if (plain_size <= plain_stack.size()) {
            plain = std::span(plain_stack).first(plain_size);
        } else {
            plain_heap.resize(plain_size);
            plain = plain_heap;
        }
        if (!cached_keys_.open_to(plain, *nonce, ciphertext, header))
            return {QuicSniffStatus::authentication_failed};

        // Pass 1: validate every frame's syntax and bounds without mutating reassembly state.
        auto const cap = hard_cap();
        std::size_t pos = 0, max_end = 0, first_offset = 0;
        std::span<std::uint8_t const> first_span{};
        FrameStats stats{};
        auto read_plain = [&](std::uint64_t& output) -> bool {
            auto result = quic::read_varint(plain.subspan(pos));
            if (result.status != quic::VarintStatus::accepted) return false;
            pos += result.consumed; output = result.value; return true;
        };
        while (pos < plain.size()) {
            std::uint64_t type = 0;
            if (!read_plain(type)) return {QuicSniffStatus::malformed};
            if (stats.total == 0) stats.first = type;
            stats.last = type;
            ++stats.total;
            if (type != 0) ++stats.non_zero;
            if (type == 0) continue;
            if (type == 1) { ++stats.ping; continue; }
            if (type == 6) {
                std::uint64_t start = 0, size = 0;
                if (!read_plain(start) || !read_plain(size) || size > plain.size() - pos)
                    return {QuicSniffStatus::malformed};
                if (start > cap || size > cap - start) return {QuicSniffStatus::too_large};
                auto const off = static_cast<std::size_t>(start);
                auto const len = static_cast<std::size_t>(size);
                if (stats.crypto == 0) { first_offset = off; first_span = plain.subspan(pos, len); }
                ++stats.crypto;
                max_end = std::max(max_end, off + len);
                pos += len;
                continue;
            }
            if (type == 2 || type == 3) {
                std::uint64_t largest = 0, ignored = 0, count = 0, range = 0;
                if (!read_plain(largest) || !read_plain(ignored) || !read_plain(count) || !read_plain(range) || range > largest)
                    return {QuicSniffStatus::malformed};
                auto smallest = largest - range;
                for (std::uint64_t i = 0; i < count; ++i) {
                    std::uint64_t gap = 0;
                    if (!read_plain(gap) || !read_plain(range) || smallest < 2 || gap > smallest - 2)
                        return {QuicSniffStatus::malformed};
                    largest = smallest - gap - 2;
                    if (range > largest) return {QuicSniffStatus::malformed};
                    smallest = largest - range;
                }
                if (type == 3 && (!read_plain(ignored) || !read_plain(ignored) || !read_plain(ignored)))
                    return {QuicSniffStatus::malformed};
                continue;
            }
            if (type == 0x1c) {
                // RFC 9000 Section 19.19: transport CONNECTION_CLOSE is legal in Initial packets.
                std::uint64_t error_code = 0, frame_type = 0, reason_len = 0;
                if (!read_plain(error_code) || !read_plain(frame_type) || !read_plain(reason_len) || reason_len > plain.size() - pos)
                    return {QuicSniffStatus::malformed};
                pos += static_cast<std::size_t>(reason_len);
                continue;
            }
            return {QuicSniffStatus::unsupported};
        }

        // Fast path: single-packet non-coalesced Initial with complete ClientHello (zero copy into reassembly buffer).
        if (!has_more && !dcid_size_ && stats.crypto == 1 && first_offset == 0 && first_span.size() >= 4) {
            auto body = (std::size_t(first_span[1]) << 16) | (std::size_t(first_span[2]) << 8) | first_span[3];
            if (first_span[0] != 1 || !body) return {QuicSniffStatus::malformed};
            if (cap < 4 || body > cap - 4) return {QuicSniffStatus::too_large};
            if (first_span.size() >= body + 4) {
                auto result = finish_from_body(first_span.subspan(4, body), stats);
                if (result.status == QuicSniffStatus::matched) cached_keys_.clear();
                return result;
            }
        }

        // Pass 2: commit CRYPTO bytes directly (single-frame O(1), multi-frame L1 linear re-walk).
        if (stats.crypto > 0) {
            if (!ensure_capacity(max_end)) return {QuicSniffStatus::too_large};
            if (stats.crypto == 1) {
                if (!commit_span(first_offset, first_span, dcid_size_ == 0)) return {QuicSniffStatus::malformed};
            } else {
                pos = 0;
                while (pos < plain.size()) {
                    std::uint64_t type = 0;
                    (void)read_plain(type);
                    if (type == 0 || type == 1) continue;
                    if (type == 6) {
                        std::uint64_t start = 0, size = 0;
                        (void)read_plain(start); (void)read_plain(size);
                        auto const len = static_cast<std::size_t>(size);
                        if (!commit_span(static_cast<std::size_t>(start), plain.subspan(pos, len), false))
                            return {QuicSniffStatus::malformed};
                        pos += len;
                        continue;
                    }
                    if (type == 2 || type == 3) {
                        std::uint64_t ignored = 0, count = 0;
                        (void)read_plain(ignored); (void)read_plain(ignored); (void)read_plain(count); (void)read_plain(ignored);
                        for (std::uint64_t i = 0; i < count; ++i) { (void)read_plain(ignored); (void)read_plain(ignored); }
                        if (type == 3) { (void)read_plain(ignored); (void)read_plain(ignored); (void)read_plain(ignored); }
                        continue;
                    }
                    if (type == 0x1c) {
                        std::uint64_t ignored = 0, reason_len = 0;
                        (void)read_plain(ignored); (void)read_plain(ignored); (void)read_plain(reason_len);
                        pos += static_cast<std::size_t>(reason_len);
                    }
                }
            }
        }
        if (!dcid_size_) { dcid_size_ = dcid_size; version_ = version; std::copy(dcid.begin(), dcid.end(), dcid_.begin()); }
        if (!largest_ || packet > *largest_) largest_ = packet;
        auto result = inspect(stats);
        if (result.status == QuicSniffStatus::matched && !has_more) cached_keys_.clear();
        return result;
    }

    // Only Initial, 0-RTT and Handshake have a usable length field. A
    // short header or Retry terminates inspection of this datagram.
    auto QuicSniffer::extent(std::span<std::uint8_t const> data) noexcept -> std::expected<Extent, QuicSniffStatus> {
        if (data.size() < 7 || (data[0] & 0xc0u) != 0xc0u) return std::unexpected(QuicSniffStatus::not_initial);
        auto version = (std::uint32_t(data[1]) << 24) | (std::uint32_t(data[2]) << 16) |
                       (std::uint32_t(data[3]) << 8) | data[4];
        if (version != kQuicVersion1 && version != kQuicVersion2 && version != kQuicVersionDraft29)
            return std::unexpected(QuicSniffStatus::unsupported);
        bool const is_v2 = version == kQuicVersion2;
        auto type = (data[0] >> 4) & 3u;
        auto initial = type == (is_v2 ? 1u : 0u);
        if (type == (is_v2 ? 0u : 3u)) return std::unexpected(QuicSniffStatus::unsupported);
        std::size_t offset = 5;
        auto dcid = std::size_t(data[offset++]);
        if (dcid > 20 || dcid > data.size() - offset) return std::unexpected(QuicSniffStatus::malformed);
        offset += dcid; if (offset >= data.size()) return std::unexpected(QuicSniffStatus::malformed);
        auto scid = std::size_t(data[offset++]);
        if (scid > 20 || scid > data.size() - offset) return std::unexpected(QuicSniffStatus::malformed);
        offset += scid;
        auto read = [&](std::uint64_t& value) -> bool {
            auto result = quic::read_varint(data.subspan(offset));
            if (result.status != quic::VarintStatus::accepted) return false;
            offset += result.consumed; value = result.value; return true;
        };
        std::uint64_t length = 0;
        if (initial) {
            std::uint64_t token = 0;
            if (!read(token) || token > data.size() - offset) return std::unexpected(QuicSniffStatus::malformed);
            offset += static_cast<std::size_t>(token);
        }
        if (!read(length) || !length || length > data.size() - offset) return std::unexpected(QuicSniffStatus::malformed);
        return Extent{offset + static_cast<std::size_t>(length), initial};
    }

    auto QuicSniffer::feed(std::span<std::uint8_t const> datagram) -> QuicSniffResult {
        if (conflicted_) return {QuicSniffStatus::malformed};
        if (finished_) return {QuicSniffStatus::matched,
            name_ ? std::optional<std::string_view>{*name_} : std::nullopt,
            ech_,
            client_ ? std::optional<std::string_view>{*client_} : std::nullopt};
        if (max_crypto_ && datagram.size() > 65535) return {QuicSniffStatus::too_large};
        QuicSniffResult result{QuicSniffStatus::not_initial};
        std::size_t offset = 0;
        while (offset < datagram.size()) {
            auto packet = extent(datagram.subspan(offset));
            if (!packet) {
                if (result.status == QuicSniffStatus::need_more || result.status == QuicSniffStatus::matched) return result;
                return {packet.error()};
            }
            bool const has_more = offset + packet->size < datagram.size();
            if (packet->initial) {
                auto current = feed_initial(datagram.subspan(offset, packet->size), has_more);
                if (conflicted_) return current;
                if (current.status == QuicSniffStatus::matched) { result = current; if (finished_) break; }
                else if (result.status != QuicSniffStatus::matched &&
                         (current.status == QuicSniffStatus::need_more || result.status != QuicSniffStatus::need_more))
                    result = current;
            }
            offset += packet->size;
        }
        if (finished_) cached_keys_.clear();
        return result;
    }
}
