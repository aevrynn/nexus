// Event-driven zero-poll OpenVPN UDP/TCP transport, codecs, and live soft-reset HostState declaration.
export module relay:openvpn_transport;
import std;
import containers.ring_queue;
import config;
import platform.socket_options;
import tls.profiles;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import openvpn.tls_crypt;
import capy;
import corosio;
import relay.l3_mux;
import :raw_l3_host;
import :types;
import :tunnel_facade;
import :session_interface;
import :openvpn_rekey;

export namespace relay::ovpn_detail {
    namespace io = ::corosio;

    inline auto now_ms() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
    }

    [[nodiscard]] inline auto is_tcp_psh_packet(std::span<std::uint8_t const> pkt) noexcept -> bool {
        if (pkt.size() < 40) return false;
        auto const ver = pkt[0] >> 4;
        if (ver == 4) {
            if (pkt[9] != 6) return false;
            std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
            return ihl >= 20 && ihl + 14 <= pkt.size() && (pkt[ihl + 13] & 0x08u) != 0;
        }
        return ver == 6 && pkt.size() >= 60 && pkt[6] == 6 && (pkt[53] & 0x08u) != 0;
    }

    struct HostState : std::enable_shared_from_this<HostState> {
        io::io_context& context;
        config::OpenVpnClientEndpoint const& cfg;
        tls::ShapedClientProfile const& tls;
        std::string const& password;
        std::optional<std::array<std::uint8_t, 256>> const& static_key_ref;
        std::optional<openvpn::TlsCryptV2ClientKey> const& v2_key_ref;
        std::vector<openvpn::Cipher> allowed_ciphers;
        platform::SocketBinding binding;
        TunnelFactory const* via;

        std::optional<io::udp_socket> udp;
        io::endpoint udp_target{};
        std::optional<io::tcp_socket> tcp;
        pro::proxy<TunnelFacade> detour_tunnel;
        std::unique_ptr<Session> detour_session;
        std::vector<std::uint8_t> tcp_rx_buf;
        std::size_t tcp_rx_head = 0;

        openvpn::DataChannel data;
        std::optional<openvpn::ControlChannel> ctrl;
        openvpn::TlsAuthCodec tls_auth;
        openvpn::TlsCryptCodec tls_crypt;
        openvpn::TlsCryptV2ClientCodec tls_crypt_v2;
        RenegState reneg;

        std::string reneg_username;
        std::string reneg_password;
        bool auth_nocache = false;
        std::uint8_t exit_notify_count = 0;
        std::uint16_t mss_v4_cap = 0;
        std::string dns_tag;
        std::uint64_t dns_gen = 0;
        std::uint64_t dns_config_gen = 0;

        std::uint32_t session_epoch_s = 0;
        openvpn::Cipher active_cipher;
        std::uint64_t local_sid = 0;
        std::optional<std::uint32_t> peer_id;
        openvpn::CompressionFraming compression = openvpn::CompressionFraming::none;
        std::uint16_t ping_s = 10;
        std::uint32_t ping_restart_s = 60;
        std::uint64_t active_key_activated_ms = 0;
        std::uint64_t last_reneg_done_ms = 0;
        std::uint64_t last_tx_ms = 0, last_rx_ms = 0;

        static constexpr std::size_t kTxQueueCap = 256;
        L3Mux mux;
        endpoints::RawL3Callbacks raw_l3;
        std::string resolved_outer_cidr;
        std::vector<std::string> resolved_outer_excludes;
        std::vector<net::UdpEndpoint> resolved_peers;
        containers::RingQueue<kTxQueueCap> tx_ring;
        std::array<std::vector<std::uint8_t>, kTxQueueCap> tx_slots;
        capy::async_event ready_event, tx_event, timer_wake;
        std::optional<std::uint64_t> armed_deadline_ms;
        bool timer_wake_pending = false, in_timer_loop = false;
        std::stop_source stop_src;
        bool started = false, connecting = false, stopped = false, loop_active = false;
        bool use_tcp = false, ctrl_codec_failed = false, udp_tx_in_flight = false;
        bool udp_tx_draining = false, udp_tx_finished = false;
        std::vector<std::vector<std::uint8_t>> exit_notify_pkts;

        HostState(io::io_context& ctx, config::OpenVpnClientEndpoint const& c, tls::ShapedClientProfile const& t,
                  std::string const& pw, std::optional<std::array<std::uint8_t, 256>> const& static_key,
                  std::optional<openvpn::TlsCryptV2ClientKey> const& v2_key,
                  platform::SocketBinding b, TunnelFactory const* d);
        ~HostState();

        auto consume_tcp_rx(std::size_t n) -> void {
            tcp_rx_head += n;
            if (tcp_rx_head == tcp_rx_buf.size()) { tcp_rx_buf.clear(); tcp_rx_head = 0; }
            else if (tcp_rx_head >= 4096 && tcp_rx_head * 2 >= tcp_rx_buf.size()) {
                tcp_rx_buf.erase(tcp_rx_buf.begin(), tcp_rx_buf.begin() + static_cast<std::ptrdiff_t>(tcp_rx_head));
                tcp_rx_head = 0;
            }
        }
        auto init_control_codec() -> void;
        auto tx_push(std::vector<std::uint8_t> pkt) noexcept -> bool {
            if (tx_ring.full()) return false;
            tx_slots[tx_ring.tail()] = std::move(pkt);
            tx_ring.commit();
            return true;
        }
        auto maybe_wake_timer(bool force, std::optional<std::uint64_t> needed_dl) noexcept -> void {
            if (in_timer_loop || timer_wake_pending) return;
            if (force || (needed_dl && (!armed_deadline_ms || *needed_dl < *armed_deadline_ms))) {
                timer_wake_pending = true; timer_wake.set();
            }
        }
        auto enqueue_wire_packet(std::vector<std::uint8_t> pkt) -> bool;
        auto encode_ctrl(openvpn::ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string> {
            if (ctrl_codec_failed) return std::unexpected("OpenVPN control codec not initialized");
            auto plain = openvpn::encode_control_packet(pkt);
            if (!plain) return plain;
            if (tls_crypt_v2.active()) return tls_crypt_v2.wrap(*plain, session_epoch_s);
            if (tls_crypt.active()) return tls_crypt.wrap(*plain, session_epoch_s);
            if (tls_auth.active()) return tls_auth.wrap(*plain, session_epoch_s);
            return plain;
        }
        auto decode_ctrl(std::span<std::uint8_t const> wire) -> std::expected<openvpn::ControlPacket, std::string> {
            if (ctrl_codec_failed) return std::unexpected("OpenVPN control codec not initialized");
            if (tls_crypt_v2.active()) { auto p = tls_crypt_v2.unwrap(wire); return p ? openvpn::decode_control_packet(*p) : std::unexpected(p.error()); }
            if (tls_crypt.active()) { auto p = tls_crypt.unwrap(wire); return p ? openvpn::decode_control_packet(*p) : std::unexpected(p.error()); }
            if (tls_auth.active()) { auto p = tls_auth.unwrap(wire); return p ? openvpn::decode_control_packet(*p) : std::unexpected(p.error()); }
            return openvpn::decode_control_packet(wire);
        }
        auto enqueue_ctrl(openvpn::ControlPacket const& pkt) -> bool {
            auto w = encode_ctrl(pkt);
            if (!w || !enqueue_wire_packet(std::move(*w))) return false;
            maybe_wake_timer(true, std::nullopt);
            return true;
        }
        static auto send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool;

        auto send_wire(std::span<std::uint8_t const> pkt) -> capy::task<bool>;
        auto recv_wire(Clock::time_point deadline) -> capy::task<std::optional<std::vector<std::uint8_t>>>;
        auto send_ctrl_packets(std::vector<openvpn::ControlPacket> const& pkts) -> capy::task<bool>;
        auto pump_app_send(tls::ApplicationIo& app, openvpn::ControlChannel& ch, std::span<std::uint8_t const> msg) -> capy::task<bool>;
        auto pump_app_recv(tls::ApplicationIo& app, openvpn::ControlChannel& ch, std::vector<std::uint8_t>& tls_rx,
                           std::vector<std::uint8_t>& plain_out, Clock::time_point dl) -> capy::task<bool>;

        auto abort_reneg() noexcept -> void;
        auto start_client_soft_reset(std::uint64_t ms) -> void;
        auto begin_reneg_tls(std::uint8_t new_kid, bool peer_init, std::uint64_t ms) -> bool;
        auto flush_reneg_app_output(std::uint64_t ms) -> bool;
        auto pump_reneg(std::uint64_t ms) -> void;
        auto handle_wire_data(std::span<std::uint8_t const> wire, std::uint64_t ms) -> void;

        static auto udp_rx_loop(HostState* h) -> capy::task<capy::results<>>;
        static auto udp_tx_loop(HostState* h) -> capy::task<capy::results<>>;
        static auto tcp_rx_loop(HostState* h) -> capy::task<capy::results<>>;
        static auto tcp_tx_loop(HostState* h) -> capy::task<capy::results<>>;
        static auto timer_loop(HostState* h) -> capy::task<capy::results<>>;
        auto stop() noexcept -> void;
    };
}
