export module relay.http3_datagrams.listener;
import std;
import relay;
import net.udp_socket;
export import relay.http3_datagrams.binding;
export import relay.http3_datagrams.network;
export import relay.http3_datagrams.forward;
import relay.http3_datagrams.session;
import net.datagram_driver;
import platform.socket_options;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.native_memory;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import quic.transport_options;
import dns.local_config;
import tls.ech_server;
import tls.server_credential;
import ngtcp2;
import capy;
import corosio;

export namespace relay::http3_datagrams {
    // All clients share the same UDP driver. A bundle owns its TLS, native
    // memory, host callbacks and transport in reverse-destruction order.
    class Listener {
        using Cids = quic::CidRegistry<0, quic::server_cid_slots>;
        using NativeSession = quic::DatagramSession<quic::TlsServer, Session<quic::TlsServer>::Application>;
        struct Bundle {
            Listener& listener;
            Cids& registry;
            quic::SessionHandle owner;
            quic::TlsServer tls;
            quic::NativeMemory<> memory;
            ServerHost host;
            NativeSession session;

            static auto source_endpoint(corosio::endpoint const& endpoint) -> net::UdpEndpoint {
                auto address=endpoint.address();
                net::UdpEndpoint peer{address.is_v4() ? std::uint8_t{4} : std::uint8_t{6},{},endpoint.port()};
                if (address.is_v4()) {
                    auto bytes=address.to_v4().to_bytes();
                    std::ranges::copy(bytes,peer.address.begin());
                } else peer.address=address.to_v6().to_bytes();
                return peer;
            }
            static auto add(void* raw, Bytes cid) noexcept -> bool {
                auto& item = *static_cast<Bundle*>(raw);
                return item.registry.insert(item.owner, cid).has_value();
            }
            static auto remove(void* raw, Bytes cid) noexcept -> void {
                auto& item = *static_cast<Bundle*>(raw);
                (void)item.registry.remove(item.owner, cid);
            }
            static auto wake(void* raw) noexcept -> void {
                auto& parent = *static_cast<Listener*>(raw);
                parent.notify();
                if (parent.ip_port_) parent.signal_wake();
            }

            Bundle(Listener& parent, Cids& cids, quic::SessionHandle id, corosio::endpoint const& peer,
                   std::optional<tls::ServerCredential> dynamic_credential)
                : listener(parent), registry(cids), owner(id),
                  tls(std::move(dynamic_credential), parent.credential_, "h3", parent.ech_keys_),
                  memory(parent.config_.native_bytes),
                  host(parent.context_, tls, parent.config_, parent.snapshots_, memory.http3(),
                       {this, add, remove}, {&parent, wake}, parent.ip_port_, parent.accounting_,
                       source_endpoint(peer), parent.resources_),
                  session(tls, host.hooks.application, parent.local_) {
                host.hooks.transport = &session.transport();
            }
        };
        struct Factory {
            using Session = NativeSession;
            using ControlFailure = quic::RetryFailure;
            Listener& listener;
            quic::RetryAdmission<64> retry;
            std::optional<quic::RetryClaims> permit;
            std::optional<ControlFailure> error;
            std::vector<std::unique_ptr<Bundle>> bundles;
            explicit Factory(Listener& owner) noexcept:listener(owner) {}
            auto admit(ngtcp2::ngtcp2_pkt_hd const& initial,corosio::endpoint const& peer,Clock::time_point now,std::size_t bytes) noexcept -> bool {
                permit.reset();auto result=retry.inspect(initial,peer,now,bytes);if(!result){if(!error)error=result.error();return false;}permit=*result;return permit.has_value();
            }
            auto control_failure() const noexcept {return error;}
            auto control_output(std::span<std::uint8_t> bytes,Clock::time_point now) noexcept -> std::expected<std::optional<net::DatagramOutput>,ControlFailure> {if(error)return std::unexpected(*error);return retry.output(bytes,now);}
            auto control_transmitted(std::uint64_t token,Clock::time_point now) noexcept {return retry.transmitted(token,now);}
            auto control_next_expiry() const noexcept {return retry.next_expiry();}
            auto control_expire(Clock::time_point now) noexcept {return retry.expire(now);}
            auto control_request_stop() noexcept -> void {retry.request_stop();}
            auto control_stop() noexcept -> void {permit.reset();retry.stop();}
            auto control_drained() const noexcept -> bool {return retry.drained();}
            auto create(quic::SessionHandle owner,Cids& registry,std::span<std::uint8_t const> source,ngtcp2::ngtcp2_pkt_hd const& initial,
                corosio::endpoint const& peer,Clock::time_point now) noexcept -> std::expected<Session*,int> {
                namespace n = ::ngtcp2;
                try {
                    if(!permit || !std::ranges::equal(permit->retry.bytes(),std::span(initial.dcid.data).first(initial.dcid.datalen)))return std::unexpected(n::err_callback_failure);
                    auto verified=*permit;permit.reset();
                    if (owner.slot >= bundles.size()) bundles.resize(owner.slot + 1);
                    auto& entry=bundles[owner.slot];if(entry)return std::unexpected(n::err_callback_failure);
                    std::optional<tls::ServerCredential> dyn_cred;
                    if(listener.atomic_credential_) {
                        auto cur=listener.atomic_credential_->clone_current();
                        if(!cur)return std::unexpected(n::err_callback_failure);
                        dyn_cred.emplace(std::move(*cur));
                    } else if(!listener.credential_)return std::unexpected(n::err_callback_failure);
                    entry=std::make_unique<Bundle>(listener,registry,owner,peer,std::move(dyn_cred));
                    quic::TransportOptions options;options.native_bytes=listener.config_.native_bytes;options.enable_datagrams=true;
                    auto params=quic::TransportProfile<16, 16384>::parameters(options);
                    auto settings=quic::TransportProfile<16, 16384>::settings(options);
                    if(!params || !settings){entry.reset();return std::unexpected(n::err_invalid_argument);}
                    if (!entry->host.hooks.connection) { entry.reset(); return std::unexpected(n::err_callback_failure); }
                    params->initial_max_streams_bidi = listener.config_.binding.settings.max_streams;
                    n::ngtcp2_cid_init(&params->original_dcid,verified.original.data.data(),verified.original.size);params->original_dcid_present=1;
                    params->retry_scid=initial.dcid;params->retry_scid_present=1;
                    settings->token=initial.token;settings->tokenlen=initial.tokenlen;settings->token_type=n::NGTCP2_TOKEN_TYPE_RETRY;
                    n::ngtcp2_cid cid{};n::ngtcp2_cid_init(&cid,source.data(),source.size());
                    auto code=entry->session.start(true,initial.scid,cid,peer,*settings,*params,entry->memory.transport(),now);
                    if(code){entry->host.stop();entry->session.stop();entry->session.drain();entry.reset();return std::unexpected(code);}
                    if (listener.ip_withdrawing_) entry->host.withdraw_ip();
                    listener.notify();
                    listener.signal_wake();
                    return &entry->session;
                } catch (...) {
                    if (owner.slot < bundles.size()) bundles[owner.slot].reset();
                    listener.failed_ = true;
                    listener.signal_wake();
                    return std::unexpected(n::err_callback_failure);
                }
            }
            auto application_drained(this Factory const& self, quic::SessionHandle id, Session const&) noexcept -> bool {
                return id.slot < self.bundles.size() && self.bundles[id.slot] && self.bundles[id.slot]->host.drained();
            }
            auto failed(this Factory& self, quic::SessionHandle id, int) noexcept -> void {
                if (id.slot < self.bundles.size() && self.bundles[id.slot]) self.bundles[id.slot]->host.stop();
                self.listener.notify();
                self.listener.signal_wake();
            }
            auto destroy(this Factory& self, quic::SessionHandle id, Session&) noexcept -> void {
                if (id.slot >= self.bundles.size()) return;
                auto& bundle = self.bundles[id.slot];
                self.listener.clean_ &= bundle && bundle->host.clean() && !bundle->memory.used();
                bundle.reset();
                self.listener.notify();
                self.listener.signal_wake();
            }
        };
        using Port=quic::DatagramPort<Factory, 0, quic::server_cid_slots, 8, true>;
        using Driver=net::DatagramDriver<Port>;
        corosio::io_context& context_;ListenerConfig const& config_;tls::ServerCredential const* credential_=nullptr;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_{};
        std::shared_ptr<tls::EchServerKeys const> ech_keys_{};
        dns::LocalSnapshotSource& snapshots_;
        Device* ip_port_;
        relay::Server& accounting_;
        ListenerResources resources_;
        bool ip_withdrawing_=false;
        corosio::udp_socket socket_;corosio::endpoint local_;Factory factory_;Port port_;Driver driver_;capy::async_event changed_;capy::async_event* wake_=nullptr;
        std::stop_source stop_;bool prepared_=false,started_=false,stopped_=false,root_=false,monitor_=false,failed_=false,clean_=true;
        auto signal_wake() noexcept -> void {if(wake_)wake_->set();}
        auto monitor() -> capy::task<> {
            while(true) {
                changed_.clear();
                for(auto& entry:factory_.bundles)if(entry && entry->session.stopping())entry->host.stop();
                port_.maintain();
                if(stopped_ && !root_ && port_.drained())break;
                auto [error]=co_await changed_.wait();if(error && !stopped_){failed_=true;stop();}
            }
        }
        struct Root {
            Listener* owner;explicit Root(Listener& value) noexcept:owner(&value){owner->root_=true;}
            Root(Root const&)=delete;Root(Root&& other) noexcept:owner(std::exchange(other.owner,nullptr)){}
            ~Root(){if(owner){owner->stop();owner->root_=false;owner->port_.stop();owner->port_.drain();owner->changed_.set();owner->signal_wake();}}
        };
    public:
        Listener(corosio::io_context& context, ListenerConfig const& config, tls::ServerCredential const* credential,
                 std::shared_ptr<tls::AtomicServerCredential> atomic_credential, dns::LocalSnapshotSource& snapshots,
                 Device* ip_port, relay::Server& accounting, std::shared_ptr<tls::EchServerKeys const> ech_keys = {})
            : context_(context), config_(config), credential_(credential),
              atomic_credential_(std::move(atomic_credential)), ech_keys_(std::move(ech_keys)),
              snapshots_(snapshots), ip_port_(ip_port), accounting_(accounting),
              socket_(context), factory_(*this), port_(factory_), driver_(socket_, port_) {}
        Listener(Listener const&) = delete;
        auto operator=(Listener const&) -> Listener& = delete;
        ~Listener() { stop(); port_.drain(); if (!drained()) std::terminate(); }

        auto process_traffic_closes(this Listener& self) -> void {
            if (self.stopped_) return;
            for (auto& item : self.factory_.bundles)
                if (item && !item->session.stopping()) item->host.maintain();
        }
        auto prepare(corosio::endpoint local,bool reuse=false) -> std::expected<corosio::endpoint,std::error_code> {
            if(prepared_ || stopped_)return std::unexpected(std::make_error_code(std::errc::operation_not_permitted));
            (void)factory_.retry.configure_rate_limit(quic::RetryRateLimit{0,0,true});
            if(!factory_.retry.initialize()) {stop();return std::unexpected(std::make_error_code(std::errc::io_error));}
            if(auto error=socket_.open(local.address().family()))return std::unexpected(error);
            platform::disable_udp_connreset(platform::to_socket_handle(socket_.native_handle()));
            if(local.address().is_v6())if(auto error=socket_.set_option(corosio::socket_option::v6_only(true)))return std::unexpected(error);
            if(reuse)if(auto error=socket_.set_option(corosio::socket_option::reuse_port(true)))return std::unexpected(error);
            if(auto error=socket_.bind(local))return std::unexpected(error);local_=socket_.local_endpoint();prepared_=true;return local_;
        }
        auto set_wake(capy::async_event* ev) noexcept -> void {wake_=ev;}
        auto notify() noexcept -> void {driver_.notify();changed_.set();}
        auto start() -> void {
            if(!prepared_ || started_ || stopped_)throw std::logic_error("HTTP/3 listener cannot start");started_=true;
            bool monitor_launched=false;
            try {
                monitor_=true;
                capy::run_async(context_.get_executor(),[this]() noexcept {monitor_=false;changed_.set();signal_wake();},
                    [this](std::exception_ptr) noexcept {monitor_=false;failed_=true;stop();signal_wake();})(monitor());
                monitor_launched=true;
                capy::run_async(context_.get_executor(),stop_.get_token(),[guard=Root(*this)](auto) noexcept {},
                    [this](std::exception_ptr) noexcept {failed_=true;stop();})(driver_.run());
            }catch(...) {if(!monitor_launched)monitor_=false;stop();if(!root_)port_.stop();changed_.set();signal_wake();throw;}
        }
        auto stop() noexcept -> void {
            if(std::exchange(stopped_,true))return;
            for(auto& entry:factory_.bundles)if(entry)entry->host.stop();
            driver_.finish();if(!started_)port_.stop();stop_.request_stop();changed_.set();signal_wake();
        }
        auto maintain() noexcept -> void {port_.maintain();}
        auto poll_ip(this Listener& self) -> void {
            if (!self.ip_port_ || self.stopped_) return;
            for (auto& entry : self.factory_.bundles) if (entry && !entry->session.stopping())
                if (!entry->host.poll_ip()) entry->session.request_stop();
        }
        auto withdraw_ip(this Listener& self) noexcept -> void {
            if (std::exchange(self.ip_withdrawing_, true)) return;
            for (auto& entry : self.factory_.bundles) if (entry && !entry->session.stopping())
                entry->host.withdraw_ip();
            self.notify();
        }
        auto drained() const noexcept -> bool {return stopped_ && !root_ && !monitor_ && port_.drained();}
        auto clean() const noexcept -> bool {return clean_;}
        auto failed() const noexcept -> bool {return failed_ || driver_.failure().has_value() || (ip_port_ && *ip_port_ && !(*ip_port_)->healthy());}
        auto sessions() const noexcept -> std::size_t {return port_.size();}
    };
}
