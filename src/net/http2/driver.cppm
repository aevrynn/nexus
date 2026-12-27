export module http2.driver;
import std;
import net.socket_stream;
import capy;
import corosio;

export namespace http2::detail {
    using DriverClock=std::chrono::steady_clock;
    using DriverDeadline=net::StreamDeadline;
    // Store the event operation in the calling coroutine. Both the untimed
    // path and the deadline race use the caller's executor and stop token.
    class DriverWait {
        using Plain=capy::async_event::wait_awaiter;
        using Timed=decltype(corosio::timeout(std::declval<Plain>(),DriverClock::time_point{}));
        capy::async_event& event_;
        bool const& canceled_;
        bool const& finished_;
        DriverDeadline deadline_;
        bool clear_;
        std::variant<std::monostate,Plain,Timed> operation_;
    public:
        DriverWait(capy::async_event& event,bool const& canceled,bool const& finished,
            DriverDeadline deadline,bool clear);
        DriverWait(DriverWait&&) noexcept;
        ~DriverWait();
        auto await_ready() -> bool;
        auto await_suspend(std::coroutine_handle<> h,capy::await_context const* ctx) -> std::coroutine_handle<>;
        auto await_resume() -> bool;
        auto timed_out() const noexcept -> bool {return deadline_ && DriverClock::now()>=*deadline_;}
    };

    // One concrete protocol owner and one lower reader/writer. Policy is direct
    // compile-time state; existing application locks stay in their host.
    template<class Lower,class Protocol,class Policy>
    class Driver {
    public:
        using Failure=typename Policy::Failure;
        static constexpr std::size_t input_bytes=16640,output_bytes=16384;
    private:
        Lower& lower_;
        std::unique_ptr<Protocol> protocol_;
        capy::async_event changed_,work_;
        DriverDeadline deadline_;
        std::optional<Failure> failure_;
        [[no_unique_address]] Policy policy_;
        bool started_=false,running_=false,finished_=false,canceled_=false,drained_=false,output_closed_=false;
        struct ReaderGuard {
            Driver& owner;bool released=false;
            ~ReaderGuard(){if(!released)owner.cancel();}
        };
        struct RunGuard {
            Driver& owner;
            ~RunGuard(){owner.running_=false;if(!owner.finished_)owner.cancel();}
        };
        auto input_complete() const noexcept -> bool{return policy_.input_complete(*protocol_);}
        auto finish() noexcept -> void {finished_=true;changed_.set();work_.set();}
        auto reader() -> capy::task<capy::results<>> {
            ReaderGuard guard{*this};
            std::array<std::uint8_t,input_bytes> input;
            std::size_t discarded=0;
            bool peer_eof=false;
            while(!canceled_&&!finished_){
                // After the protocol completes, wait for FIN/close_notify before
                // draining trailing transport bytes with the same reader.
                bool const draining=input_complete();
                if(draining){
                    while(!output_closed_&&!canceled_){changed_.clear();if(!co_await wait(changed_,{}))break;}
                    if(canceled_)break;
                    if(peer_eof){finish();break;}
                }
                auto received=co_await lower_.read(input,deadline_);
                if(finished_||canceled_)break;
                if(!draining&&input_complete()){
                    // A read already in flight when the protocol finished
                    // belongs to the same discard budget as the final drain.
                    if(received){
                        if(*received>input.size()){stop(policy_.protocol_failure());break;}
                        discarded=*received;peer_eof=!*received;
                    }
                    continue;
                }
                auto const timed_out=expired(deadline_);
                if(!received||*received>input.size()||timed_out){
                    if constexpr(requires{policy_.read_failure(received.error(),timed_out);}){
                        if(!received){stop(policy_.read_failure(received.error(),timed_out));break;}
                    }
                    stop(policy_.transport_failure(timed_out));break;
                }
                if(draining){
                    if(!*received){finish();break;}
                    if(*received>65536-discarded){stop(policy_.protocol_failure());break;}
                    discarded+=*received;
                    continue;
                }
                if(!*received){
                    auto ended=protocol_->finish_input();if(!ended){stop(ended.error());break;}
                    peer_eof=true;changed_.set();wake();
                    while(!input_complete()&&!canceled_){changed_.clear();if(!co_await wait(changed_,{}))break;}
                    continue;
                }
                std::span<std::uint8_t const> pending=std::span(input).first(*received);
                while(!pending.empty()){
                    auto consumed=protocol_->receive(pending);
                    if(!consumed||!*consumed||*consumed>pending.size()){
                        stop(consumed?policy_.protocol_failure():consumed.error());break;
                    }
                    pending=pending.subspan(*consumed);
                }
                if(!canceled_&&!finished_){policy_.after_receive(*this);changed_.set();wake();}
            }
            guard.released=true;
            co_return capy::results<>{canceled_?std::make_error_code(std::errc::io_error):std::error_code{}};
        }
        auto flush() -> capy::task<capy::results<>> {
            ReaderGuard guard{*this};std::array<std::uint8_t,output_bytes> output;
            while(!canceled_&&!finished_){
                if(expired(deadline_)){stop(policy_.transport_failure(true));break;}
                if constexpr(requires{protocol_->check_keepalive(DriverClock::now());}){
                    if(protocol_->keepalive_enabled()&&!policy_.finish_after_drain(*protocol_)){
                        auto ka=protocol_->check_keepalive(DriverClock::now());
                        if(!ka){stop(ka.error());break;}
                    }
                }
                if constexpr(requires{policy_.output_failure(*protocol_);})
                    if(auto failure=policy_.output_failure(*protocol_)){stop(*failure);break;}
                auto size=protocol_->output(output);if(!size){stop(size.error());break;}
                if(*size){
                    drained_=false;
                    auto send_dl=deadline_;
                    if constexpr(requires{protocol_->ping_in_flight_deadline();})
                        if(auto pd=protocol_->ping_in_flight_deadline())send_dl=limit(pd);
                    if(*size>output.size()){stop(policy_.protocol_failure());break;}
                    auto sent=co_await lower_.send(std::span(output).first(*size),send_dl);
                    auto const timed_out=expired(send_dl);
                    if(!sent||timed_out){stop(policy_.transport_failure(timed_out));break;}
                    if constexpr(requires{policy_.after_write(*this);})policy_.after_write(*this);
                    changed_.set();continue;
                }
                drained_=true;changed_.set();
                if(policy_.finish_after_drain(*protocol_)){
                    if constexpr(requires{policy_.before_close(*this);})policy_.before_close(*this);
                    // Kernel write completion is not peer delivery. Preserve
                    // the receiving half while FIN/close_notify and queued
                    // application records reach the peer, using one budget.
                    auto closed=co_await lower_.close_output(deadline_);
                    auto const timed_out=expired(deadline_);
                    if(!closed||timed_out){stop(policy_.transport_failure(timed_out));break;}
                    output_closed_=true;changed_.set();
                    while(!finished_&&!canceled_){changed_.clear();if(!co_await wait(changed_,{}))break;}
                    break;
                }
                if constexpr(requires{protocol_->next_keepalive_deadline();}){
                    if(protocol_->keepalive_enabled()){
                        if(auto next=protocol_->next_keepalive_deadline()){
                            work_.clear();
                            auto effective=limit(*next);
                            auto [err]=co_await corosio::timeout(work_.wait(),*effective);
                            if(canceled_||finished_)break;
                            if(expired(deadline_)){stop(policy_.transport_failure(true));break;}
                            if(err&&err!=capy::cond::timeout){stop(policy_.canceled_failure());break;}
                            continue;
                        }
                    }
                }
                work_.clear();if(!co_await wait(work_,{}))break;
            }
            guard.released=true;
            co_return capy::results<>{canceled_?std::make_error_code(std::errc::io_error):std::error_code{}};
        }
    public:
        Driver(Lower& lower,std::unique_ptr<Protocol> protocol,DriverDeadline deadline={})
            :lower_(lower),protocol_(std::move(protocol)),deadline_(deadline){if(!protocol_)throw std::invalid_argument("HTTP2 driver requires a session");}
        Driver(Driver const&)=delete;
        auto operator=(Driver const&) -> Driver& = delete;
        ~Driver(){if constexpr(requires{Policy::host_cancels;}){if constexpr(!Policy::host_cancels)cancel();}else cancel();}
        auto protocol() noexcept -> Protocol&{return *protocol_;}
        auto protocol() const noexcept -> Protocol const&{return *protocol_;}
        auto changed() noexcept -> capy::async_event&{return changed_;}
        auto limit(DriverDeadline requested={}) const noexcept -> DriverDeadline {
            if(!deadline_)return requested;if(!requested)return deadline_;return std::min(*deadline_,*requested);
        }
        auto shorten(DriverDeadline value) noexcept -> void{deadline_=limit(value);}
        static auto expired(DriverDeadline deadline) noexcept -> bool{return deadline&&DriverClock::now()>=*deadline;}
        auto stop(Failure error) noexcept -> void {
            if(canceled_)return;
            failure_=protocol_->failure().value_or(error);
            canceled_=true;lower_.cancel();changed_.set();work_.set();
            if constexpr(requires{policy_.on_stop(*protocol_,*failure_);})policy_.on_stop(*protocol_,*failure_);
        }
        auto failed() const noexcept -> Failure{return failure().value_or(policy_.canceled_failure());}
        auto canceled() const noexcept -> bool{return canceled_;}
        auto finished() const noexcept -> bool{return finished_;}
        auto drained() const noexcept -> bool{return !running_;}
        auto output_drained() const noexcept -> bool{return drained_;}
        auto failure() const noexcept -> std::optional<Failure>{return failure_?failure_:protocol_->failure();}
        auto wake() noexcept -> void{drained_=false;work_.set();}
        auto cancel() noexcept -> void{
            if(!finished_&&!canceled_)stop(policy_.canceled_failure());
        }
    private:
        // Only connection-owned waits propagate failure to the driver.
        class ConnectionWait : public DriverWait {
            Driver& owner_;
        public:
            ConnectionWait(Driver& owner,capy::async_event& event,DriverDeadline deadline)
                :DriverWait(event,owner.canceled_,owner.finished_,deadline,false),owner_(owner){}
            auto await_resume() -> bool {
                if(DriverWait::await_resume())return true;
                if(!owner_.finished_&&!owner_.canceled_)
                    owner_.stop(timed_out()?owner_.policy_.transport_failure(true):owner_.policy_.canceled_failure());
                return false;
            }
        };
    public:
        auto wait(capy::async_event& event,DriverDeadline requested) {
            return ConnectionWait(*this,event,limit(requested));
        }
        // An application waiter owns no connection. A timeout/stop is local
        // to its ticket; a final notification still exposes the last response.
        auto wait_change(DriverDeadline deadline={}) {
            return DriverWait(changed_,canceled_,finished_,limit(deadline),true);
        }
        auto run() -> capy::task<capy::results<>> {
            if(started_||canceled_)co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
            started_=running_=true;RunGuard guard{*this};
            auto [error,input,output]=co_await capy::when_all(reader(),flush());(void)input;(void)output;
            co_return capy::results<>{canceled_&&!error?std::make_error_code(std::errc::io_error):error};
        }
    };
}

module :private;

namespace http2::detail {
    DriverWait::DriverWait(capy::async_event& event,bool const& canceled,bool const& finished,
        DriverDeadline deadline,bool clear)
        :event_(event),canceled_(canceled),finished_(finished),deadline_(deadline),clear_(clear) {
        // Construct the timer's stop source before Capy's noexcept await_ready.
        // The timer itself is armed only on suspension.
        if(canceled_||finished_)return;
        if(deadline_)operation_.emplace<Timed>(corosio::timeout(event_.wait(),*deadline_));
        else operation_.emplace<Plain>(event_.wait());
    }
    DriverWait::DriverWait(DriverWait&&) noexcept=default;
    DriverWait::~DriverWait()=default;

    auto DriverWait::await_ready() -> bool {
        if(canceled_||finished_||timed_out()){
            operation_.emplace<std::monostate>();
            return true;
        }
        if(clear_)event_.clear();
        return deadline_?std::get<Timed>(operation_).await_ready():std::get<Plain>(operation_).await_ready();
    }

    auto DriverWait::await_suspend(std::coroutine_handle<> h,capy::await_context const* ctx) -> std::coroutine_handle<> {
        if(deadline_)return std::get<Timed>(operation_).await_suspend(h,ctx);
        return std::get<Plain>(operation_).await_suspend(h,ctx);
    }

    auto DriverWait::await_resume() -> bool {
        if(operation_.index()==0)return false;
        auto [error]=deadline_?std::get<Timed>(operation_).await_resume():std::get<Plain>(operation_).await_resume();
        return !error&&!canceled_&&!timed_out();
    }
}
