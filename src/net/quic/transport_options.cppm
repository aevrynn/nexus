export module quic.transport_options;
import std;
import quic.varint;
import quic.receive_windows;
import ngtcp2;

export namespace quic {
    enum class StatelessRetry : std::uint8_t { always, auto_mode, off };
    enum class CongestionControl : std::uint8_t { cubic, bbr, reno };

    struct PortRange {
        std::uint16_t first = 0, last = 0;
    };

    struct TransportOptions {
        std::chrono::milliseconds handshake_timeout{10000}, idle_timeout{300000};
        std::size_t native_bytes = 8 * 1024 * 1024;
        bool enable_datagrams = false;
        std::optional<std::size_t> max_udp_payload_size;
        bool disable_path_mtu_discovery = false;
        std::size_t write_stream_data_thresh = 0;
        CongestionControl cc = CongestionControl::cubic;
        StatelessRetry stateless_retry = StatelessRetry::always;
        ReceiveWindows receive_windows;
        std::vector<PortRange> port_ranges;
        std::chrono::milliseconds hop_interval{0};
        std::chrono::milliseconds hop_interval_max{0};
        std::optional<std::size_t> retry_burst;
        std::optional<std::uint32_t> retry_rate_per_second;
        std::optional<std::size_t> max_sessions;

        [[nodiscard]] auto valid(std::size_t extra_udp_overhead = 0) const noexcept -> bool {
            bool hop_ok = port_ranges.empty()
                ? (hop_interval.count() == 0 && hop_interval_max.count() == 0)
                : (hop_interval >= std::chrono::milliseconds(500) && hop_interval <= std::chrono::hours(24) &&
                   (hop_interval_max.count() == 0 ||
                    (hop_interval_max >= hop_interval && hop_interval_max <= std::chrono::hours(24))) &&
                   std::ranges::all_of(port_ranges, [](PortRange r) { return r.first != 0 && r.first <= r.last; }));
            return hop_ok && handshake_timeout.count() > 0 && handshake_timeout <= std::chrono::hours(1) &&
                idle_timeout.count() > 0 && idle_timeout <= std::chrono::hours(24) &&
                native_bytes >= 65536 && native_bytes <= 1024ull * 1024 * 1024 &&
                receive_windows.valid(native_bytes) &&
                write_stream_data_thresh <= 65535 &&
                (!retry_burst || (*retry_burst >= 1 && *retry_burst <= 10000)) &&
                (!retry_rate_per_second || *retry_rate_per_second <= 100000) &&
                (!retry_burst || !retry_rate_per_second || *retry_rate_per_second > 0) &&
                (!max_udp_payload_size || (*max_udp_payload_size >= 1200 + extra_udp_overhead && *max_udp_payload_size <= 1500));
        }
    };

    template<std::size_t Streams, std::size_t Window>
    struct TransportProfile {
        static constexpr std::size_t kEffectiveStreams = Streams ? Streams : std::size_t{1024};
        static_assert((Streams == 0 || (Streams >= 4 && Streams <= 65535)) && Window >= 512 && Window <= max_varint / kEffectiveStreams);

        static auto auto_stream_window(TransportOptions const& options) noexcept -> std::size_t {
            if (options.receive_windows.configured()) return options.receive_windows.max_stream;
            if constexpr (Window < 262144) return 0;
            return std::min<std::size_t>(4 * 1024 * 1024, std::max<std::size_t>(Window, options.native_bytes / 2));
        }

        static auto auto_connection_window(TransportOptions const& options) noexcept -> std::size_t {
            if (options.receive_windows.configured()) return options.receive_windows.max_connection;
            if constexpr (Window < 262144) return 0;
            return std::min<std::size_t>(6 * 1024 * 1024, std::max<std::size_t>(Window * 2, (options.native_bytes * 3) / 4));
        }

        static auto settings(TransportOptions const& options, std::size_t extra_udp_overhead = 0) noexcept
            -> std::expected<ngtcp2::ngtcp2_settings, int> {
            namespace n = ::ngtcp2;
            if (!options.valid(extra_udp_overhead)) return std::unexpected(n::err_invalid_argument);
            n::ngtcp2_settings result{};
            n::ngtcp2_settings_default_versioned(n::settings_version, &result);
            result.handshake_timeout = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(options.handshake_timeout).count());
            result.cc_algo = options.cc == CongestionControl::bbr ? n::NGTCP2_CC_ALGO_BBR :
                             options.cc == CongestionControl::reno ? n::NGTCP2_CC_ALGO_RENO :
                             n::NGTCP2_CC_ALGO_CUBIC;
            if (options.max_udp_payload_size) result.max_tx_udp_payload_size = *options.max_udp_payload_size;
            result.no_pmtud = options.disable_path_mtu_discovery;
            result.write_stream_data_thresh = options.write_stream_data_thresh;
            result.max_stream_window = auto_stream_window(options);
            result.max_window = auto_connection_window(options);
            if (extra_udp_overhead) {
                if (result.max_tx_udp_payload_size < 1200 + extra_udp_overhead)
                    return std::unexpected(n::err_invalid_argument);
                result.max_tx_udp_payload_size -= extra_udp_overhead;
            }
            return result;
        }

        static auto parameters(TransportOptions const& options, std::size_t extra_udp_overhead = 0) noexcept
            -> std::expected<ngtcp2::ngtcp2_transport_params, int> {
            namespace n = ::ngtcp2;
            if (!options.valid(extra_udp_overhead)) return std::unexpected(n::err_invalid_argument);
            n::ngtcp2_transport_params result{};
            n::ngtcp2_transport_params_default_versioned(n::transport_params_version, &result);
            auto const& windows = options.receive_windows;
            result.initial_max_stream_data_bidi_local = result.initial_max_stream_data_bidi_remote =
                windows.configured() ? windows.initial_stream : Window;
            result.initial_max_stream_data_uni = 16384;
            auto const default_conn_window = std::min<std::size_t>(
                kEffectiveStreams * Window + 3 * 16384,
                std::max<std::size_t>(Window + 3 * 16384, options.native_bytes / 2));
            result.initial_max_data = windows.configured() ? windows.initial_connection : default_conn_window;
            result.initial_max_streams_bidi = kEffectiveStreams;
            result.initial_max_streams_uni = 3;
            result.active_connection_id_limit = 4;
            result.max_idle_timeout = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(options.idle_timeout).count());
            result.max_datagram_frame_size = options.enable_datagrams ? 65535 : 0;
            result.disable_active_migration = 0;
            return result;
        }
    };
}
