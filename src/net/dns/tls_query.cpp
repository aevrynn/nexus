module dns.tls_query;
import std;
import platform.wall_clock;
import proxy.v5;
import dns.corosio_query;
import dns.input_budget;
import platform.socket_options;
import tls.byte_stream;
import tls.connector;
import tls.profiles;
import capy;
import corosio;

namespace dns {
    namespace dot_detail {
        using Clock=std::chrono::steady_clock;
        using Error=detail::UdpError;
        using Io=corosio::io_context;
        using Endpoint=corosio::endpoint;
        namespace capy = ::capy;
        using namespace std::chrono_literals;

        using tls::detail::FixedPeer;
        class FastOpenStream {
            using Connector=tls::detail::FastOpenPhysicalConnector<FixedPeer,tls::ClientProfile>;
            Connector connector_;
            std::optional<tls::detail::ByteStream<Connector::Socket>> stream_;
        public:
            FastOpenStream(Io& context,Endpoint endpoint,tls::ClientProfile const& profile,platform::TcpSocketOptions const& options)
                :connector_(context,FixedPeer{endpoint},profile,options) {}
            auto start(Clock::time_point deadline) -> capy::task<bool> {
                if (co_await connector_.start(deadline)!=tls::detail::ConnectResult::connected) co_return false;
                stream_.emplace(*connector_.application()); co_return true;
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::size_t> { auto r=co_await stream_->read(bytes); co_return r.value_or(0); }
            auto send(std::span<std::uint8_t const> bytes,Clock::time_point deadline) -> capy::task<bool> { return stream_->send(bytes,deadline); }
            auto cancel() noexcept -> void {connector_.cancel();}
        };

        struct Physical { tls::ClientProfile tls; platform::TcpSocketOptions socket; };
        struct TlsProfile { std::variant<Physical,TlsDnsStreamFactory> transport; std::chrono::milliseconds connect_timeout; };
        struct ValidatedReply { Response response; InputBudget::Lease lease; bool retry_no_edns=false; };
        struct Request {
            capy::async_event wake;
            Bytes outgoing;
            Question question;
            Clock::time_point deadline;
            std::uint16_t id=0;
            bool submitted=false, sent_keepalive=false, added_opt=false, can_retry_sent=false, can_retry_unsent=false;
            std::optional<std::expected<ValidatedReply,Error>> result;

            Request(Bytes bytes,Question q,Clock::time_point until,bool keepalive,bool opt,bool retry_sent,bool retry_unsent)
                :outgoing(std::move(bytes)),question(std::move(q)),deadline(until),sent_keepalive(keepalive),added_opt(opt),
                 can_retry_sent(retry_sent),can_retry_unsent(retry_unsent) {}
        };
        auto is_questionless_edns_error(std::span<std::uint8_t const> wire,std::uint16_t id,bool added_opt) noexcept -> bool {
            if (wire.size()<12 || ((unsigned(wire[0])<<8)|wire[1])!=id) return false;
            auto const flags=(unsigned(wire[2])<<8)|wire[3];
            if (!(flags&0x8000u) || (flags&0x7a00u)) return false;
            for (std::size_t i=4;i<10;++i) if (wire[i]!=0) return false;
            auto const arcount=(unsigned(wire[10])<<8)|wire[11];
            auto const base_rc=flags&0x0fu;
            if (arcount==0) return wire.size()==12 && (base_rc==1u || base_rc==4u);
            if (arcount!=1 || wire.size()<23 || wire[12]!=0 || wire[13]!=0 || wire[14]!=41) return false;
            auto const rdlen=(std::size_t(wire[21])<<8)|wire[22];
            if (23+rdlen!=wire.size()) return false;
            for (std::size_t p=23;p<wire.size();) {
                if (wire.size()-p<4) return false;
                auto const olen=(std::size_t(wire[p+2])<<8)|wire[p+3];
                if (olen>wire.size()-(p+4)) return false;
                p+=4+olen;
            }
            auto const full_rc=(unsigned(wire[17])<<4)|base_rc;
            return full_rc==1u || full_rc==4u || (added_opt && full_rc==16u);
        }

        // One serialized executor owns the connection and request registry.
        // Each transaction ID is used once per connection, including canceled
        // queries, so a delayed response cannot be delivered to a newer query.
        class TlsConnection {
            using Connector=tls::detail::PhysicalConnector<FixedPeer,tls::ClientProfile>;
            using Stream=tls::detail::ByteStream<Connector::Socket>;
            static constexpr std::size_t max_requests=32, max_transactions=4096;

            std::shared_ptr<TlsProfile const> profile_;
            Endpoint endpoint_;
            Io& context_;
            std::optional<Connector> connector_;
            std::optional<Stream> stream_;
            TlsDnsStream routed_;
            std::vector<std::pair<std::uint16_t,std::shared_ptr<Request>>> pending_;
            std::deque<std::shared_ptr<Request>> writes_;
            std::bitset<65536> used_;
            std::size_t transactions_=0;
            std::uint64_t served_epoch_=0;
            capy::async_event writer_changed_;
            Clock::time_point idle_since_{};
            std::chrono::milliseconds idle_timeout_{10s};
            bool started_=false, quiescing_=false, closed_=false, served_=false, reuse_allowed_=true, edns_unsupported_=false;

            auto fail_unsent_writes(Error error) noexcept -> void {
                auto unsent=std::move(writes_);
                writes_.clear();
                for (auto const& req : unsent) {
                    auto it=std::ranges::find(pending_,req->id,[](auto const& entry){return entry.first;});
                    if (it!=pending_.end()) {
                        if (it!=std::prev(pending_.end())) *it=std::move(pending_.back());
                        pending_.pop_back();
                    }
                    if (!req->result) {
                        req->result.emplace(std::unexpected(error));
                        req->wake.set();
                    }
                }
            }

            auto fill(std::span<std::uint8_t> bytes) -> capy::task<bool> {
                while (!bytes.empty()) {
                    auto size=std::size_t{0};
                    if (routed_) size=co_await routed_->read(bytes);
                    else if (auto result=co_await stream_->read(bytes)) size=*result;
                    if (!size) co_return false;
                    bytes=bytes.subspan(size);
                }
                co_return true;
            }
            auto read_responses() -> capy::task<capy::results<>> {
                while (!closed_ && !quiescing_ && !pending_.empty()) {
                    std::array<std::uint8_t,2> length;
                    if (!co_await fill(length)) {close(Error::transport); break;}
                    auto size=(std::size_t(length[0])<<8)|length[1];
                    if (size<12) {close(Error::protocol); break;}
                    auto lease=default_upstream_receive_budget().acquire(size);
                    if (!lease) {close(Error::budget_exhausted); break;}
                    Bytes bytes(size);
                    if (!co_await fill(bytes)) {close(Error::transport); break;}
                    auto id=static_cast<std::uint16_t>((unsigned(bytes[0])<<8)|bytes[1]);
                    auto it=std::ranges::find(pending_,id,[](auto const& entry){return entry.first;});
                    if (!used_.test(id) || (it!=pending_.end() && !it->second->submitted)) {
                        close(Error::protocol);
                        break;
                    }
                    if (it==pending_.end()) continue;
                    auto request=std::move(it->second);
                    if (it!=std::prev(pending_.end())) *it=std::move(pending_.back());
                    pending_.pop_back();
                    if (request->sent_keepalive && is_questionless_edns_error(bytes,request->id,request->added_opt)) {
                        served_=true; ++served_epoch_;
                        request->result.emplace(ValidatedReply{Response{},std::move(*lease),true});
                    } else if (auto parsed=parse_owned_response(std::move(bytes),request->id,request->question); !parsed) {
                        request->result.emplace(std::unexpected(parsed.error()==MessageError::truncated ? Error::truncated : Error::protocol));
                    } else if (request->sent_keepalive && (parsed->rcode==1 || parsed->rcode==4 || (request->added_opt && parsed->rcode==16))) {
                        served_=true; ++served_epoch_;
                        request->result.emplace(ValidatedReply{std::move(*parsed),std::move(*lease),true});
                    } else {
                        served_=true; ++served_epoch_;
                        std::optional<TcpKeepalive> ka;
                        if (parsed->edns || request->sent_keepalive || request->added_opt) {
                            auto stripped=strip_response_tcp_keepalive(*parsed,request->id,request->question,request->added_opt,true);
                            if (!stripped) request->result.emplace(std::unexpected(Error::protocol));
                            else {
                                if (request->sent_keepalive) ka=*stripped;
                                request->result.emplace(ValidatedReply{std::move(*parsed),std::move(*lease),false});
                            }
                        } else request->result.emplace(ValidatedReply{std::move(*parsed),std::move(*lease),false});
                        if (ka) apply_keepalive(*ka);
                    }
                    if (pending_.empty()) { quiescing_=true; writer_changed_.set(); }
                    request->wake.set();
                }
                co_return capy::results<>{};
            }
            auto write_requests() -> capy::task<capy::results<>> {
                while (!closed_ && !quiescing_) {
                    if (writes_.empty()) {
                        writer_changed_.clear();
                        auto [error]=co_await writer_changed_.wait();
                        if (error) {close(Error::canceled); break;}
                        continue;
                    }
                    if (!reuse_allowed_) {
                        fail_unsent_writes(Error::transport);
                        if (pending_.empty()) quiescing_=true;
                        break;
                    }
                    auto request=std::move(writes_.front());
                    writes_.pop_front();
                    if (Clock::now()>=request->deadline) continue;
                    request->submitted=true;
                    auto bytes=std::move(request->outgoing);
                    // Once writing starts, frame integrity belongs to the
                    // connection. A waiter's timeout cannot interrupt it.
                    auto deadline=std::min(request->deadline,Clock::now()+5s);
                    auto sent=routed_ ? co_await routed_->send(bytes,deadline) : co_await stream_->send(bytes,deadline);
                    if (!sent) {
                        close(Error::transport);
                        break;
                    }
                }
                co_return capy::results<>{};
            }
            auto run() -> capy::task<> {
                if (closed_) co_return;
                if (!stream_ && !routed_ && !co_await connect(Clock::now()+profile_->connect_timeout)) {
                    close(Error::transport);
                    co_return;
                }
                (void)co_await capy::when_all(read_responses(),write_requests());
            }

            auto connect(Clock::time_point deadline) -> capy::task<bool> {
                if (auto const* factory=std::get_if<TlsDnsStreamFactory>(&profile_->transport)) {
                    routed_=(*factory)(context_,endpoint_);
                    co_return routed_ && co_await routed_->start(deadline) && !closed_;
                }
                auto const& physical=std::get<Physical>(profile_->transport);
                connector_.emplace(context_,FixedPeer{endpoint_},physical.tls,physical.socket);
                if (co_await connector_->start(deadline)!=tls::detail::ConnectResult::connected || closed_)
                    co_return false;
                stream_.emplace(*connector_->application());
                co_return true;
            }

        public:
            TlsConnection(Io& context,std::shared_ptr<TlsProfile const> profile,Endpoint endpoint)
                :profile_(std::move(profile)),endpoint_(endpoint),context_(context) {}

            [[nodiscard]] auto idle() const noexcept -> bool {return !started_;}
            [[nodiscard]] auto reusable() const noexcept -> bool {return served_;}
            [[nodiscard]] auto pending_count() const noexcept -> std::size_t {return pending_.size();}
            [[nodiscard]] auto all_pending_retryable() const noexcept -> bool { return std::ranges::all_of(pending_,[](auto const& e){return e.second->submitted ? e.second->can_retry_sent : e.second->can_retry_unsent;}); }
            [[nodiscard]] auto served_epoch() const noexcept -> std::uint64_t {return served_epoch_;}
            [[nodiscard]] auto evict(Clock::time_point now) const noexcept -> bool {
                return idle() && (closed_ || !reuse_allowed_ || transactions_>=max_transactions || now>=idle_since_+idle_timeout_);
            }
            [[nodiscard]] auto accepts(TlsProfile const& profile,Endpoint endpoint) const noexcept -> bool {
                return &profile==profile_.get() && endpoint==endpoint_ && !closed_ && reuse_allowed_ &&
                    pending_.size()<max_requests && writes_.size()<max_requests && transactions_<max_transactions;
            }
            [[nodiscard]] auto supports_edns() const noexcept -> bool {return !edns_unsupported_;}
            auto mark_edns_unsupported() noexcept -> void {edns_unsupported_=true;}
            auto apply_keepalive(TcpKeepalive const& keepalive) noexcept -> void {
                if (!keepalive.present || !keepalive.timeout) return;
                auto const timeout=*keepalive.timeout;
                if (timeout<=0ms) {
                    reuse_allowed_=false; idle_timeout_=0ms;
                    fail_unsent_writes(Error::transport);
                    if (pending_.empty()) { quiescing_=true; writer_changed_.set(); }
                    if (idle()) close(Error::transport);
                    return;
                }
                if (!reuse_allowed_) return;
                idle_timeout_=timeout-std::min(timeout/10,std::chrono::milliseconds{1000});
            }
            auto close(Error error) noexcept -> void {
                if (std::exchange(closed_,true)) return;
                if (connector_) connector_->cancel();
                if (routed_) {
                    routed_->cancel();
                    if (!started_) routed_={};
                }
                writes_.clear();
                auto pending=std::move(pending_);
                writer_changed_.set();
                for (auto const& [id,request]:pending) {
                    request->result.emplace(std::unexpected(error));
                    request->wake.set();
                }
            }
            auto leave(std::shared_ptr<Request> const& request) noexcept -> void {
                auto it=std::ranges::find(pending_,request->id,[](auto const& entry){return entry.first;});
                if (it==pending_.end()) return;
                if (it!=std::prev(pending_.end())) *it=std::move(pending_.back());
                pending_.pop_back();
                std::erase(writes_,request);
                if (pending_.empty()) close(Error::canceled);
            }
            auto submit(std::shared_ptr<Request> const& request,std::uint16_t id) -> void {
                while (used_.test(id)) ++id;
                request->id=id;
                request->outgoing[2]=static_cast<std::uint8_t>(id>>8);
                request->outgoing[3]=static_cast<std::uint8_t>(id);
                writes_.push_back(request);
                try {pending_.emplace_back(id,request);}
                catch (...) { writes_.pop_back(); throw; }
                used_.set(id);
                ++transactions_;
                writer_changed_.set();
            }
            auto start(Io& context,std::shared_ptr<TlsConnection> self) -> void {
                if (std::exchange(started_,true)) return;
                try {
                    capy::run_async(context.get_executor(),[self,&context] {
                        self->idle_since_=Clock::now();
                        self->quiescing_=false;
                        self->started_=false;
                        if (self->closed_ || (!self->reuse_allowed_ && self->pending_.empty())) {
                            self->close(Error::transport);
                            self->routed_={};
                        } else if (!self->pending_.empty()) self->start(context,self);
                    },[self](std::exception_ptr) noexcept {
                        self->started_=false;
                        self->close(Error::transport);
                        self->routed_={};
                    })(run());
                } catch (...) {
                    started_=false;
                    close(Error::transport);
                    throw;
                }
            }
        };

        // Corosio owns the pool and shuts it down while its socket services
        // are still alive. Per-generation profile identities never share TLS
        // connections even when the new endpoint and credentials are equal.
        class TlsPool final : public capy::execution_context::service {
            std::vector<std::shared_ptr<TlsConnection>> connections_;
            std::deque<std::pair<std::weak_ptr<TlsProfile const>,Endpoint>> no_edns_;
            bool stopped_=false;
            auto shutdown() noexcept -> void override {stop();}

        public:
            explicit TlsPool(capy::execution_context&) {}
            auto stop() noexcept -> void { stopped_=true; for (auto const& c:connections_) c->close(Error::canceled); connections_.clear(); no_edns_.clear(); }
            auto resume() noexcept -> void {stopped_=false;}
            auto supports_edns(std::shared_ptr<TlsProfile const> const& p,Endpoint ep) noexcept -> bool {
                std::erase_if(no_edns_,[](auto const& e){return e.first.expired();});
                return !std::ranges::any_of(no_edns_,[&](auto const& e){return e.second==ep && !e.first.owner_before(p) && !p.owner_before(e.first);});
            }
            auto mark_no_edns(std::shared_ptr<TlsProfile const> const& p,Endpoint ep) -> void {
                if (!supports_edns(p,ep)) return;
                if (no_edns_.size()>=64) no_edns_.pop_front();
                no_edns_.emplace_back(p,ep);
            }
            auto reap(Clock::time_point now) noexcept -> void {
                std::erase_if(no_edns_,[](auto const& e){return e.first.expired();});
                std::erase_if(connections_,[now](auto const& c){ if (!c->evict(now)) return false; c->close(Error::canceled); return true; });
            }
            auto acquire(Io& context,std::shared_ptr<TlsProfile const> const& profile,Endpoint endpoint) -> std::shared_ptr<TlsConnection> {
                if (stopped_) return {};
                reap(Clock::now());
                auto existing=std::ranges::find_if(connections_,[&](auto const& c){return c->accepts(*profile,endpoint);});
                if (existing!=connections_.end()) return *existing;
                constexpr std::size_t capacity=32;
                if (connections_.size()==capacity) {
                    auto idle=std::ranges::find_if(connections_,[](auto const& c){return c->idle();});
                    if (idle==connections_.end()) return {};
                    connections_.erase(idle);
                }
                auto connection=std::make_shared<TlsConnection>(context,profile,endpoint);
                if (!supports_edns(profile,endpoint)) connection->mark_edns_unsupported();
                connections_.push_back(connection);
                return connection;
            }
        };

        struct TlsQuery {
            std::shared_ptr<TlsProfile const> profile;

            static auto wait_request(capy::async_event& wake,Clock::time_point until) -> capy::task<std::error_code> {
                auto [ec]=co_await corosio::timeout(wake.wait(),until);
                co_return ec;
            }

            auto operator()(Io& context,Endpoint endpoint,QueryMessage const& query,std::uint16_t id,
                Clock::time_point deadline,InputBudget& budget,std::stop_token stop) const
                -> capy::task<std::expected<Response,Error>> {
                auto& pool=context.use_service<TlsPool>();
                bool retried_transport=false, retried_no_edns=false, mark_no_edns=false;
                for (;;) {
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (Clock::now()>=deadline) co_return std::unexpected(Error::timeout);
                    auto connection=pool.acquire(context,profile,endpoint);
                    if (!connection) co_return std::unexpected(Error::budget_exhausted);
                    if (mark_no_edns) { pool.mark_no_edns(profile,endpoint); connection->mark_edns_unsupported(); }
                    bool const allow_keepalive=!retried_no_edns && connection->supports_edns() && pool.supports_edns(profile,endpoint);
                    bool const edns0_query=query.edns && query.edns->version==0;
                    bool added_opt=false, sent_keepalive=false;
                    std::expected<Bytes,MessageError> encoded=std::unexpected(MessageError::invalid_name);
                    auto encode_clean=[&]{
                        if (!query.edns || !std::ranges::any_of(query.edns->options,[](QueryOption const& o){return o.code==edns_option_tcp_keepalive;})) return encode_query(query);
                        QueryMessage clean=query; std::erase_if(clean.edns->options,[](QueryOption const& o){return o.code==edns_option_tcp_keepalive;}); return encode_query(clean);
                    };
                    if (!query.edns && allow_keepalive) {
                        QueryMessage upstream=query; upstream.edns=QueryEdns{1232,0,false,{{edns_option_tcp_keepalive,{}}}};
                        encoded=encode_query(upstream);
                        if (encoded) { added_opt=true; sent_keepalive=true; }
                        else if (encoded.error()==MessageError::limit) encoded=encode_clean();
                    } else if (edns0_query && allow_keepalive) {
                        QueryMessage upstream=query;
                        std::erase_if(upstream.edns->options,[](QueryOption const& opt){return opt.code==edns_option_tcp_keepalive;});
                        if (upstream.edns->options.size()<128) {
                            upstream.edns->options.push_back({edns_option_tcp_keepalive,{}}); encoded=encode_query(upstream);
                            if (encoded) sent_keepalive=true; else if (encoded.error()==MessageError::limit) encoded=encode_clean();
                        } else encoded=encode_clean();
                    } else encoded=encode_clean();
                    if (!encoded || encoded->size()>65535) co_return std::unexpected(Error::invalid_query);
                    Bytes frame{static_cast<std::uint8_t>(encoded->size()>>8),static_cast<std::uint8_t>(encoded->size())};
                    frame.insert(frame.end(),encoded->begin(),encoded->end());
                    bool retryable=connection->reusable();
                    auto const epoch_before=connection->served_epoch();
                    bool const can_retry_sent=(retryable && !retried_transport) || (sent_keepalive && !retried_no_edns);
                    auto request=std::make_shared<Request>(std::move(frame),query.question,deadline,sent_keepalive,added_opt,can_retry_sent,!retried_transport);
                    connection->submit(request,id);
                    bool const check_liveness=retryable && !retried_transport && connection->pending_count()==1;
                    struct Registration { TlsConnection& connection; std::shared_ptr<Request> const& request; ~Registration() {connection.leave(request);} } registration{*connection,request};
                    connection->start(context,connection);
                    auto const wait_deadline=check_liveness ? std::min(deadline,Clock::now()+2s) : deadline;
                    auto error=co_await capy::run(stop)(wait_request(request->wake,wait_deadline));
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (check_liveness && capy::is_timeout(error) && !request->result && Clock::now()<deadline) {
                        if (connection->served_epoch()==epoch_before && connection->all_pending_retryable()) {
                            if (sent_keepalive && request->submitted) retried_no_edns=true;
                            connection->close(Error::transport);
                            retried_transport=true;
                            continue;
                        }
                        request->wake.clear();
                        if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                        error={};
                        if (!request->result)
                            error=co_await capy::run(stop)(wait_request(request->wake,deadline));
                        if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    }
                    if (Clock::now()>=deadline || capy::is_timeout(error)) {
                        if (!retryable && sent_keepalive && request->submitted && connection->served_epoch()==0) pool.mark_no_edns(profile,endpoint);
                        co_return std::unexpected(Error::timeout);
                    }
                    if (error) co_return std::unexpected(Error::canceled);
                    if (!request->result) co_return std::unexpected(Error::transport);
                    auto& result=*request->result;
                    if (!result) {
                        if (sent_keepalive && !retried_no_edns && request->submitted && result.error()==Error::transport) {
                            if (!retryable) { pool.mark_no_edns(profile,endpoint); connection->mark_edns_unsupported(); mark_no_edns=true; }
                            retried_no_edns=true; retried_transport=true; continue;
                        }
                        if ((retryable || !request->submitted) && !retried_transport && result.error()==Error::transport) {
                            retried_transport=true; continue;
                        }
                        co_return std::unexpected(result.error());
                    }
                    if (result->retry_no_edns) {
                        if (sent_keepalive && !retried_no_edns) {
                            pool.mark_no_edns(profile,endpoint); connection->mark_edns_unsupported(); mark_no_edns=true; retried_no_edns=true; continue;
                        }
                        if (result->response.wire.empty()) co_return std::unexpected(Error::protocol);
                    }
                    std::optional<InputBudget::Lease> lease;
                    if (&budget!=&default_upstream_receive_budget()) {
                        lease=budget.acquire(result->response.wire.size());
                        if (!lease) co_return std::unexpected(Error::budget_exhausted);
                    }
                    result->response.wire[0]=static_cast<std::uint8_t>(id>>8);
                    result->response.wire[1]=static_cast<std::uint8_t>(id);
                    co_return std::move(result->response);
                }
            }
        };
    }

    auto stop_tls_queries(corosio::io_context& context) noexcept -> void {
        if (auto* pool=context.find_service<dot_detail::TlsPool>()) pool->stop();
    }
    auto resume_tls_queries(corosio::io_context& context) noexcept -> void {
        if (auto* pool=context.find_service<dot_detail::TlsPool>()) pool->resume();
    }

    auto reap_idle_tls_queries(corosio::io_context& context,std::chrono::steady_clock::time_point now) noexcept -> void {
        if (auto* pool=context.find_service<dot_detail::TlsPool>()) pool->reap(now);
    }

    auto make_tls_query(std::string_view server_name,std::string_view ca_file,platform::TcpSocketOptions options,
        std::chrono::milliseconds connect_timeout, std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<detail::ProtectedQuery,std::string> {
        auto profile=tls::ClientProfile::load(server_name,ca_file,0x001d,false,{});
        if (!profile) return std::unexpected(std::move(profile.error()));
        profile->wall_clock = clock;
        if (options.tcp_fast_open.value_or(false)) {
            auto factory=[profile=std::move(*profile),options=std::move(options)](dot_detail::Io& context,dot_detail::Endpoint endpoint)
                -> TlsDnsStream {
                return pro::make_proxy<TlsDnsStreamFacade,dot_detail::FastOpenStream>(context,endpoint,profile,options);
            };
            return make_routed_tls_query(std::move(factory),connect_timeout);
        }
        return detail::ProtectedQuery{dot_detail::TlsQuery{std::make_shared<dot_detail::TlsProfile const>(
            dot_detail::TlsProfile{dot_detail::Physical{std::move(*profile),std::move(options)},connect_timeout})}};
    }

    auto make_routed_tls_query(TlsDnsStreamFactory factory,std::chrono::milliseconds connect_timeout)
        -> std::expected<detail::ProtectedQuery,std::string> {
        if (!factory) return std::unexpected("missing routed DoT stream factory");
        return detail::ProtectedQuery{dot_detail::TlsQuery{std::make_shared<dot_detail::TlsProfile const>(
            dot_detail::TlsProfile{std::move(factory),connect_timeout})}};
    }
}
