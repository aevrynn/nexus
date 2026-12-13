export module hysteria2.transport_options;
import std;
import quic.transport_options;
import quic.receive_windows;
import hysteria2.auth;
import ngtcp2;

export namespace hysteria2 {
    using quic::StatelessRetry;
    using quic::CongestionControl;
    using quic::PortRange;

    struct TransportOptions {
        std::chrono::milliseconds handshake_timeout{10000}, idle_timeout{300000};
        std::size_t native_bytes = 8 * 1024 * 1024;
        bool udp = true;
        // Borrowed immutable secret; its owner must outlive the transport.
        std::optional<std::span<std::uint8_t const>> salamander_password;
        // Physical UDP payload limit, including the optional Salamander salt.
        std::optional<std::size_t> max_udp_payload_size;
        bool disable_path_mtu_discovery = false;
        std::size_t write_stream_data_thresh = 0;
        CongestionPolicy congestion;
        CongestionControl cc = CongestionControl::cubic;
        StatelessRetry stateless_retry = StatelessRetry::always;
        quic::ReceiveWindows receive_windows;
        std::vector<PortRange> port_ranges;
        std::chrono::milliseconds hop_interval{0};
        std::chrono::milliseconds hop_interval_max{0};
        std::optional<std::size_t> retry_burst;
        std::optional<std::uint32_t> retry_rate_per_second;
        std::optional<std::size_t> max_sessions;

        [[nodiscard]] auto salamander_overhead() const noexcept -> std::size_t {
            return salamander_password ? 8u : 0u;
        }

        [[nodiscard]] auto to_quic() const -> quic::TransportOptions {
            return {
                .handshake_timeout = handshake_timeout,
                .idle_timeout = idle_timeout,
                .native_bytes = native_bytes,
                .enable_datagrams = udp,
                .max_udp_payload_size = max_udp_payload_size,
                .disable_path_mtu_discovery = disable_path_mtu_discovery,
                .write_stream_data_thresh = write_stream_data_thresh,
                .cc = cc,
                .stateless_retry = stateless_retry,
                .receive_windows = receive_windows,
                .port_ranges = port_ranges,
                .hop_interval = hop_interval,
                .hop_interval_max = hop_interval_max,
                .retry_burst = retry_burst,
                .retry_rate_per_second = retry_rate_per_second,
                .max_sessions = max_sessions,
            };
        }

        [[nodiscard]] auto valid() const noexcept -> bool {
            if (congestion.send_bps > 1000000000000ull || congestion.receive_bps > 1000000000000ull)
                return false;
            if (salamander_password && salamander_password->empty()) return false;
            try {
                return to_quic().valid(salamander_overhead());
            } catch (...) {
                return false;
            }
        }
    };

    // Delegates directly to quic::TransportProfile while reserving the 8-byte
    // outer Salamander salt within the physical UDP payload budget.
    template<std::size_t Streams, std::size_t Window>
    struct TransportProfile {
        using Base = quic::TransportProfile<Streams, Window>;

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

        static auto settings(TransportOptions const& options) noexcept -> std::expected<ngtcp2::ngtcp2_settings, int> {
            if (!options.valid()) return std::unexpected(ngtcp2::err_invalid_argument);
            try {
                return Base::settings(options.to_quic(), options.salamander_overhead());
            } catch (...) {
                return std::unexpected(ngtcp2::err_invalid_argument);
            }
        }

        static auto parameters(TransportOptions const& options) noexcept -> std::expected<ngtcp2::ngtcp2_transport_params, int> {
            if (!options.valid()) return std::unexpected(ngtcp2::err_invalid_argument);
            try {
                return Base::parameters(options.to_quic(), options.salamander_overhead());
            } catch (...) {
                return std::unexpected(ngtcp2::err_invalid_argument);
            }
        }
    };
}
