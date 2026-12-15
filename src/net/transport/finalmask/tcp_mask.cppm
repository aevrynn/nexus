// Orthogonal TCP FinalMask stream adapter (fragment + header masking) compatible with UnifiedStreamSocket.
export module net.finalmask_tcp;
import std;
import capy;
import corosio;
import crypto;
import platform.socket_options;
export import net.finalmask_config;

export namespace net::finalmask {
    namespace tcp_detail {
        inline auto random_in_range(Range r) noexcept -> std::uint32_t {
            if (r.to <= r.from) return r.from;
            std::array<std::uint8_t, 4> buf{};
            if (!crypto::random_bytes(buf)) return r.from;
            std::uint32_t v = (std::uint32_t{buf[0]} << 24) | (std::uint32_t{buf[1]} << 16) |
                              (std::uint32_t{buf[2]} << 8) | std::uint32_t{buf[3]};
            auto span = static_cast<std::uint64_t>(r.to - r.from) + 1u;
            return r.from + static_cast<std::uint32_t>(v % span);
        }

        inline auto delay_ms(std::uint32_t ms) -> capy::task<bool> {
            if (ms == 0) co_return true;
            auto [ec] = co_await corosio::delay(std::chrono::milliseconds(ms));
            co_return !ec;
        }
    }

    // Wraps a lower stream (corosio::tcp_socket, FastOpenStream, or any LowerStreamFacade-compatible stream)
    // and applies ordered TCP FinalMask transforms (tcp[0] = innermost, tcp[N-1] = outermost).
    // Satisfies net::LowerStreamFacade so it binds directly into net::UnifiedStreamSocket.
    template<class Lower>
    class TcpMaskStream {
        Lower& lower_;
        std::vector<TcpMaskEntry> entries_;
        std::uint64_t write_count_ = 0;
        bool headers_sent_ = false;
        bool headers_received_ = false;
        std::vector<std::uint8_t> unread_;
        std::size_t unread_off_ = 0;
        bool canceled_ = false;

        auto lower_write_all(std::span<std::uint8_t const> data) -> capy::task<bool> {
            if constexpr (requires { lower_.send(data); }) {
                co_return co_await lower_.send(data);
            } else {
                while (!data.empty()) {
                    auto [ec, n] = co_await lower_.write_some(capy::const_buffer(data.data(), data.size()));
                    if (ec || n == 0 || n > data.size() || canceled_) co_return false;
                    data = data.subspan(n);
                }
                co_return true;
            }
        }

        auto lower_read_some(std::span<std::uint8_t> buf) -> capy::task<std::expected<std::size_t, std::string>> {
            if constexpr (requires { lower_.read(buf); }) {
                auto r = co_await lower_.read(buf);
                if (!r) co_return std::unexpected("lower read failed");
                co_return *r;
            } else {
                auto [ec, n] = co_await lower_.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                if (capy::is_eof(ec)) co_return std::size_t{0};
                if (ec || n > buf.size() || canceled_) co_return std::unexpected("socket read failed");
                co_return n;
            }
        }

        auto send_fragmented(std::span<std::uint8_t const> data, TcpFragmentConfig const& cfg,
            std::uint64_t packet_index) -> capy::task<bool> {
            // TLS Hello record fragmentation (Xray "tlshello"):
            // If payload begins with a TLS Handshake record (0x16 0x03 0x00..0x04), split the
            // record body into valid sub-records with fresh 5-byte TLS record headers.
            if (cfg.tls_hello_only) {
                if (packet_index != 1 || data.size() < 6 || data[0] != 0x16u || data[1] != 0x03u) {
                    co_return co_await lower_write_all(data);
                }
                std::size_t const rec_len = (std::size_t{data[3]} << 8) | std::size_t{data[4]};
                if (5u + rec_len > data.size()) {
                    co_return co_await lower_write_all(data);
                }
                auto body = data.subspan(5, rec_len);
                auto tail = data.subspan(5 + rec_len);
                std::vector<std::uint8_t> frame;
                std::size_t off = 0;
                std::uint32_t splits = 0;
                while (off < body.size()) {
                    std::size_t rem = body.size() - off;
                    std::size_t chunk = rem;
                    if (cfg.max_split == 0 || splits + 1u < cfg.max_split) {
                        auto target = std::max<std::uint32_t>(1u, tcp_detail::random_in_range(cfg.length));
                        chunk = std::min<std::size_t>(rem, target);
                    }
                    frame.resize(5u + chunk);
                    frame[0] = data[0];
                    frame[1] = data[1];
                    frame[2] = data[2];
                    frame[3] = static_cast<std::uint8_t>((chunk >> 8) & 0xffu);
                    frame[4] = static_cast<std::uint8_t>(chunk & 0xffu);
                    std::copy_n(body.data() + off, chunk, frame.data() + 5u);
                    if (!co_await lower_write_all(frame)) co_return false;
                    off += chunk;
                    ++splits;
                    if (off < body.size()) {
                        auto gap = tcp_detail::random_in_range(cfg.interval_ms);
                        if (gap > 0 && !co_await tcp_detail::delay_ms(gap)) co_return false;
                    }
                }
                if (!tail.empty()) co_return co_await lower_write_all(tail);
                co_return true;
            }

            // General byte fragmentation for packets in [cfg.packets.from, cfg.packets.to].
            std::uint64_t const lo = cfg.packets.from == 0 ? 1u : cfg.packets.from;
            std::uint64_t const hi = cfg.packets.to < lo ? lo : cfg.packets.to;
            if (packet_index < lo || packet_index > hi) {
                co_return co_await lower_write_all(data);
            }
            std::size_t off = 0;
            std::uint32_t splits = 0;
            while (off < data.size()) {
                std::size_t rem = data.size() - off;
                std::size_t chunk = rem;
                if (cfg.max_split == 0 || splits + 1u < cfg.max_split) {
                    auto target = std::max<std::uint32_t>(1u, tcp_detail::random_in_range(cfg.length));
                    chunk = std::min<std::size_t>(rem, target);
                }
                if (!co_await lower_write_all(data.subspan(off, chunk))) co_return false;
                off += chunk;
                ++splits;
                if (off < data.size()) {
                    auto gap = tcp_detail::random_in_range(cfg.interval_ms);
                    if (gap > 0 && !co_await tcp_detail::delay_ms(gap)) co_return false;
                }
            }
            co_return true;
        }

        auto consume_incoming_headers() -> capy::task<bool> {
            // Strip outermost header first (N-1 -> 0), matching Xray-core finalmask chain order.
            for (std::size_t i = entries_.size(); i-- > 0;) {
                if (entries_[i].kind != TcpMaskKind::header) continue;
                auto const& hdr = entries_[i].header;
                if (!hdr.recv_delimiter.empty()) {
                    constexpr std::size_t kMaxHeaderBytes = 16384;
                    std::array<std::uint8_t, 512> tmp{};
                    for (;;) {
                        auto view = std::span(unread_).subspan(unread_off_);
                        auto it = std::search(view.begin(), view.end(), hdr.recv_delimiter.begin(), hdr.recv_delimiter.end());
                        if (it != view.end()) {
                            unread_off_ += static_cast<std::size_t>(it - view.begin()) + hdr.recv_delimiter.size();
                            if (unread_off_ == unread_.size()) { unread_.clear(); unread_off_ = 0; }
                            break;
                        }
                        if (view.size() >= kMaxHeaderBytes) co_return false;
                        auto n = co_await lower_read_some(tmp);
                        if (!n || *n == 0) co_return false;
                        unread_.insert(unread_.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(*n));
                    }
                } else if (hdr.recv_strip_bytes > 0) {
                    std::size_t need = hdr.recv_strip_bytes;
                    std::array<std::uint8_t, 512> tmp{};
                    while (unread_.size() - unread_off_ < need) {
                        auto n = co_await lower_read_some(tmp);
                        if (!n || *n == 0) co_return false;
                        unread_.insert(unread_.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(*n));
                    }
                    unread_off_ += need;
                    if (unread_off_ == unread_.size()) { unread_.clear(); unread_off_ = 0; }
                }
            }
            headers_received_ = true;
            co_return true;
        }

    public:
        TcpMaskStream(Lower& lower, std::span<TcpMaskEntry const> entries)
            : lower_(lower), entries_(entries.begin(), entries.end()) {}

        auto cancel() noexcept -> void {
            canceled_ = true;
            lower_.cancel();
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (canceled_) co_return false;
            if (bytes.empty()) co_return true;
            ++write_count_;

            if (write_count_ == 1) {
                if constexpr (requires { lower_.native_handle(); }) {
                    platform::tune_tcp_low_latency(lower_.native_handle());
                }
            }
            // Apply outermost active fragmenter if present.
            TcpFragmentConfig const* frag = nullptr;
            for (std::size_t i = entries_.size(); i-- > 0;) {
                if (entries_[i].kind == TcpMaskKind::fragment) {
                    frag = &entries_[i].fragment;
                    break;
                }
            }

            // Compose prefixes from outermost (N-1) down to innermost (0) before first payload.
            std::vector<std::uint8_t> combined;
            std::span<std::uint8_t const> payload = bytes;
            if (!headers_sent_) {
                headers_sent_ = true;
                std::size_t prefix_total = 0;
                for (auto const& e : entries_) {
                    if (e.kind == TcpMaskKind::header) prefix_total += e.header.send_prefix.size();
                }
                if (prefix_total > 0) {
                    combined.reserve(prefix_total + (frag && frag->tls_hello_only ? 0u : bytes.size()));
                    for (std::size_t i = entries_.size(); i-- > 0;) {
                        if (entries_[i].kind == TcpMaskKind::header && !entries_[i].header.send_prefix.empty()) {
                            auto const& p = entries_[i].header.send_prefix;
                            combined.insert(combined.end(), p.begin(), p.end());
                        }
                    }
                    if (frag && frag->tls_hello_only) {
                        if (!co_await lower_write_all(combined)) co_return false;
                    } else {
                        combined.insert(combined.end(), bytes.begin(), bytes.end());
                        payload = combined;
                    }
                }
            }

            if (frag) co_return co_await send_fragmented(payload, *frag, write_count_);
            co_return co_await lower_write_all(payload);
        }

        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (canceled_) co_return std::unexpected("canceled");
            if (bytes.empty()) co_return std::size_t{0};
            if (!headers_received_) {
                if (!co_await consume_incoming_headers()) co_return std::unexpected("finalmask header decode failed");
            }
            if (unread_off_ < unread_.size()) {
                auto avail = unread_.size() - unread_off_;
                auto take = std::min(avail, bytes.size());
                std::copy_n(unread_.data() + unread_off_, take, bytes.data());
                unread_off_ += take;
                if (unread_off_ == unread_.size()) { unread_.clear(); unread_off_ = 0; }
                co_return take;
            }
            co_return co_await lower_read_some(bytes);
        }

        auto close_output() -> capy::task<bool> {
            if constexpr (requires { lower_.close_output(); }) {
                co_return co_await lower_.close_output();
            } else if constexpr (requires { lower_.close_output_some(); }) {
                auto [ec, _] = co_await lower_.close_output_some();
                co_return !ec;
            } else {
                auto ec = lower_.shutdown(corosio::shutdown_send);
                co_return !ec;
            }
        }
    };
}
