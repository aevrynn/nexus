export module quic.datagram_session;
import std;
import net.datagram_driver;
import quic.connection;
import quic.endpoint_path;
import quic.pmtud_native;
import ngtcp2;
import corosio;

export namespace quic {
    // This owner supplies synchronous native/path/token policy. The shared
    // port and the standalone endpoint both use the sole generic UDP driver.
    // The application and its concrete TLS handler outlive this owner.
    template<class Tls,class Application> class DatagramSession {
    public:
        using Failure=int;
        using Transport=Connection<Tls,Application>;
    private:
        Application& application_;
        corosio::endpoint const& local_;
        Transport transport_;
        std::uint64_t token_=0,pending_=0;
        std::size_t pending_size_=0,burst_bytes_=0;
        struct DeferredPacket { corosio::endpoint peer; std::size_t path_limit=0; };
        std::optional<DeferredPacket> deferred_;
        std::vector<std::uint8_t> deferred_bytes_;
        bool stopped_=false,shaping_=true,pmtud_=true,mtu_fallback_=false,brutal_active_=false;
        std::size_t pending_path_limit_=0,recovery_goal_=0;
        net::DatagramDeadline reprobe_;
        static constexpr auto reprobe_interval=std::chrono::minutes(10);
        static auto time(net::DatagramClock::time_point point) noexcept -> std::uint64_t {return std::chrono::duration_cast<std::chrono::nanoseconds>(point.time_since_epoch()).count();}
        auto flush_pacing(net::DatagramClock::time_point now) noexcept -> void {
            if(!burst_bytes_ || !transport_.native())return;
            burst_bytes_=0;
            ngtcp2::ngtcp2_conn_update_pkt_tx_time(transport_.native(),time(now));
        }
    public:
        DatagramSession(Tls& tls,Application& application,corosio::endpoint const& local) noexcept:application_(application),local_(local),transport_(tls,application){application.attach(transport_);}
        DatagramSession(DatagramSession const&)=delete;
        auto operator=(DatagramSession const&) -> DatagramSession& = delete;
        ~DatagramSession(){stop();drain();}
        auto transport() noexcept -> Transport& {return transport_;}
        [[nodiscard]] auto can_active_migrate() const noexcept -> bool {
            return !stopping() && transport_.can_active_migrate();
        }
        auto migrate_immediate(corosio::endpoint const& new_local, corosio::endpoint const& peer,
                               net::DatagramClock::time_point now) -> std::expected<void, int> {
            if (!can_active_migrate()) return std::unexpected(ngtcp2::err_invalid_state);
            flush_pacing(now);
            EndpointPath path(new_local, peer);
            auto err = transport_.migrate_immediate(path.native(), time(now));
            if (err) return std::unexpected(err);
            mtu_fallback_ = false;
            reprobe_.reset();
            recovery_goal_ = 0;
            if (pmtud_ && transport_.native()) (void)nexus_ngtcp2_restart_pmtud(transport_.native(), 1);
            return {};
        }
        auto start(bool server,ngtcp2::ngtcp2_cid const& destination,ngtcp2::ngtcp2_cid const& source,corosio::endpoint const& peer,ngtcp2::ngtcp2_settings settings,ngtcp2::ngtcp2_transport_params const& parameters,ngtcp2::ngtcp2_mem const& memory,net::DatagramClock::time_point now) -> int {
            EndpointPath path(local_,peer);settings.initial_ts=time(now);shaping_=!settings.no_tx_udp_payload_size_shaping;pmtud_=!settings.no_pmtud;
            return transport_.start(server,destination,source,path.native(),settings,parameters,memory);
        }
        auto request_stop() noexcept -> void {stopped_=true;application_.request_stop();}
        auto stopping() const noexcept -> bool {return stopped_ || application_.stopping();}
        // Call only after native callbacks, borrowed packets and business roots
        // have drained. The port enforces this for all of its concrete owners.
        auto stop() noexcept -> void {application_.joined();transport_.stop();deferred_.reset();std::vector<std::uint8_t>{}.swap(deferred_bytes_);pending_=0;pending_size_=0;burst_bytes_=0;brutal_active_=false;}
        auto drain() noexcept -> void {application_.drain();}
        auto next_expiry() const noexcept -> net::DatagramDeadline {
            if(stopping())return {};
            net::DatagramDeadline result=reprobe_;
            auto next=transport_.expiry();
            if(next && *next!=std::numeric_limits<std::uint64_t>::max()) {
                auto native=net::DatagramClock::time_point(std::chrono::nanoseconds(*next));
                if(!result || native<*result)result=native;
            }
            if constexpr(requires {application_.next_expiry();}) {
                if(auto app_next=application_.next_expiry();app_next && (!result || *app_next<*result)) result=app_next;
            }
            return result;
        }
        auto receive(corosio::endpoint const& peer,std::span<std::uint8_t const> bytes,net::DatagramClock::time_point now) -> std::expected<void,int> {
            if(stopping())return {};
            auto const ts=time(now);
            application_.time(ts);
            if constexpr(requires {application_.expire(ts);}) {
                if(auto app_err=application_.expire(ts)) return std::unexpected(app_err);
            }
            EndpointPath path(local_,peer);auto error=transport_.read(path.native(),nullptr,bytes,ts);
            if(error==ngtcp2::err_draining){request_stop();return {};}
            if(error)return std::unexpected(error);return {};
        }
        auto expire(net::DatagramClock::time_point now) -> std::expected<void,int> {
            if(stopping())return {};
            if constexpr(requires {application_.expire(time(now));}) {
                if(auto app_err=application_.expire(time(now))) return std::unexpected(app_err);
            }
            auto error=transport_.expire(time(now));if(error)return std::unexpected(error);
            if(reprobe_ && now>=*reprobe_) {
                if(ngtcp2::ngtcp2_conn_get_path_max_tx_udp_payload_size2(transport_.native())>=recovery_goal_) {
                    reprobe_.reset();recovery_goal_=0;
                } else {
                    error=nexus_ngtcp2_restart_pmtud(transport_.native(),0);
                    if(error)return std::unexpected(error);
                    reprobe_=now+reprobe_interval;
                }
            }
            return {};
        }
    private:
        auto first_packet(std::span<std::uint8_t> bytes,net::DatagramClock::time_point now,
                          ngtcp2::ngtcp2_path_storage& path) -> std::expected<std::optional<net::DatagramOutput>,int> {
            namespace n = ::ngtcp2;
            if(stopping())return std::optional<net::DatagramOutput>{};
            if(pending_ || token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(n::err_invalid_argument);
            if(deferred_) {
                auto const size=deferred_bytes_.size();
                if(size>bytes.size())return std::unexpected(n::err_invalid_argument);
                auto pkt=*deferred_;deferred_.reset();
                std::memcpy(bytes.data(),deferred_bytes_.data(),size);
                pending_path_limit_=pkt.path_limit;
                return net::DatagramOutput{pkt.peer,size,0,shaping_ && size>pkt.path_limit,shaping_ && size>1200};
            }
            if constexpr(requires {application_.take_congestion();}) {
                if(auto selected=application_.take_congestion();selected && selected->first) {
                    flush_pacing(now);
                    auto code=nexus_ngtcp2_set_brutal(transport_.native(),selected->first,selected->second,time(now));
                    if(code)return std::unexpected(code);
                    brutal_active_=true;
                }
            }
            // Native selects the authenticated path; incoming source addresses
            // neither select a session nor silently replace its output peer.
            n::ngtcp2_path_storage_zero(&path);
            auto path_limit=n::ngtcp2_conn_get_path_max_tx_udp_payload_size2(transport_.native());
            if(mtu_fallback_)bytes=bytes.first(std::min<std::size_t>(bytes.size(),1200));
            auto result=application_.output(bytes,time(now),&path.path);if(!result)return std::unexpected(result.error());
            if(!*result){flush_pacing(now);return std::optional<net::DatagramOutput>{};}
            auto peer=EndpointPath::endpoint(path.path.remote);if(!peer)return std::unexpected(n::err_invalid_argument);
            pending_path_limit_=path_limit;
            return net::DatagramOutput{*peer,*result,0,shaping_ && *result>path_limit,shaping_ && *result>1200};
        }
    public:
        auto output(std::span<std::uint8_t> bytes,net::DatagramClock::time_point now) -> std::expected<std::optional<net::DatagramOutput>,int> {
            ngtcp2::ngtcp2_path_storage path{};
            auto result=first_packet(bytes,now,path);
            if (result && *result) {
                pending_size_=(**result).size;
                (**result).token=pending_=++token_;
            }
            return result;
        }
        auto output_batch(std::span<std::uint8_t> slab,net::DatagramClock::time_point now) -> std::expected<std::optional<net::DatagramBatchOutput>,int> {
            namespace n = ::ngtcp2;
            bool const deferred=deferred_.has_value();
            n::ngtcp2_path_storage path{};
            auto first=first_packet(slab.first(std::min<std::size_t>(slab.size(),1500)),now,path);
            if(!first)return std::unexpected(first.error());
            if(!*first)return std::optional<net::DatagramBatchOutput>{};
            auto const& packet=**first;
            auto const seg_size=packet.size;
            if(deferred) {
                pending_size_=seg_size;pending_=++token_;
                return net::DatagramBatchOutput{packet.peer,seg_size,static_cast<std::uint16_t>(seg_size),
                    pending_,packet.mtu_probe,packet.mtu_recoverable};
            }
            auto const quantum=brutal_active_ ? std::size_t{0} : n::ngtcp2_conn_get_send_quantum2(transport_.native());
            auto const remaining=quantum-std::min(quantum,burst_bytes_);
            auto const budget=std::min(slab.size(),remaining);
            bool const can_gso=!mtu_fallback_ && seg_size==pending_path_limit_ && quantum>seg_size;
            std::size_t total=seg_size;
            if(can_gso && budget>=2*seg_size) {
                auto const& remote=path.path.remote;
                auto const last=std::min(budget,64*seg_size)-seg_size;
                n::ngtcp2_path_storage next_path{};
                n::ngtcp2_path_storage_zero(&next_path);
                while(total<=last) {
                    auto& next_remote=next_path.path.remote;
                    next_path.path.local.addrlen=next_remote.addrlen=0;
                    next_path.path.user_data=nullptr;
                    auto next=application_.output(slab.subspan(total,seg_size),time(now),&next_path.path);
                    if(!next)return std::unexpected(next.error());
                    if(!*next)break;
                    // Equal native addresses need no endpoint conversion. Different
                    // padding or IPv6 flow labels still use endpoint semantics.
                    if(!next_remote.addr || remote.addrlen!=next_remote.addrlen ||
                       remote.addrlen>sizeof(path.remote_addrbuf) ||
                       std::memcmp(remote.addr,next_remote.addr,remote.addrlen)!=0) {
                        auto next_peer=EndpointPath::endpoint(next_remote);
                        if(!next_peer)return std::unexpected(n::err_invalid_argument);
                        if(*next_peer!=packet.peer) {
                            deferred_bytes_.assign(slab.data()+total,slab.data()+total+*next);
                            deferred_.emplace(*next_peer,pending_path_limit_);
                            break;
                        }
                    }
                    total+=*next;
                    if(*next!=seg_size)break;
                }
            }
            pending_=++token_;
            // Account at generation time if another full segment would exceed this burst.
            if(quantum && (total>=remaining || (can_gso && total+seg_size>remaining))) {
                burst_bytes_=0;pending_size_=0;
                n::ngtcp2_conn_update_pkt_tx_time(transport_.native(),time(now));
            } else pending_size_=total;
            return net::DatagramBatchOutput{packet.peer,total,static_cast<std::uint16_t>(seg_size),pending_,
                total==seg_size && packet.mtu_probe,packet.mtu_recoverable};
        }
        auto close_output(std::span<std::uint8_t> bytes,net::DatagramClock::time_point now) -> std::expected<std::optional<net::DatagramOutput>,int> {
            namespace n = ::ngtcp2;
            if(pending_ || token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(n::err_invalid_argument);
            flush_pacing(now);
            n::ngtcp2_path_storage path{};n::ngtcp2_path_storage_zero(&path);
            n::ngtcp2_ccerr error{};n::ngtcp2_ccerr_default(&error);
            if constexpr (requires {application_.close_error(error);}) application_.close_error(error);
            auto result=transport_.write_close(bytes,&path.path,nullptr,error,time(now));
            if(!result)return std::unexpected(result.error());
            if(!*result)return std::optional<net::DatagramOutput>{};
            auto peer=EndpointPath::endpoint(path.path.remote);if(!peer)return std::unexpected(n::err_invalid_argument);
            pending_size_=0;pending_=++token_;return net::DatagramOutput{*peer,*result,pending_};
        }
        auto transmitted(std::uint64_t token,net::DatagramClock::time_point now) -> std::expected<void,int> {
            if(!pending_ || token!=pending_ || !transport_.native())return std::unexpected(ngtcp2::err_invalid_argument);
            pending_=0;
            // A completed GSO burst can already be paced at generation time.
            if (!pending_size_) return {};
            burst_bytes_+=std::exchange(pending_size_,0);
            auto const quantum=brutal_active_ ? std::size_t{0} : ngtcp2::ngtcp2_conn_get_send_quantum2(transport_.native());
            if(burst_bytes_>=quantum)flush_pacing(now);
            return {};
        }
        // ngtcp2 has already registered this packet. Treat it as lost and
        // lower the native path limit so loss recovery emits smaller packets.
        // Native probes are independent of stream and DATAGRAM payloads.
        // DATAGRAM frames in the rejected packet remain unreliable.
        auto mtu_rejected(std::uint64_t token,net::DatagramClock::time_point now) -> std::expected<void,int> {
            if(!pending_ || token!=pending_ || !transport_.native() || !shaping_)return std::unexpected(ngtcp2::err_invalid_argument);
            auto previous_limit=pending_path_limit_;
            auto result=transmitted(token,now);if(!result)return result;
            flush_pacing(now);
            if(!pmtud_) {mtu_fallback_=true;return {};}
            auto error=nexus_ngtcp2_restart_pmtud(transport_.native(),1);
            if(error)return std::unexpected(error);
            recovery_goal_=std::max(recovery_goal_,previous_limit);
            reprobe_=now+reprobe_interval;return {};
        }
    };
}
