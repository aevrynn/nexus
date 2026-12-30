import std;
import net.connection_pool;
struct Connection{
    static inline unsigned destroyed=0;
    unsigned id,leases=0,cancels=0,stops=0;
    bool accepting=true,running=true;
    explicit Connection(unsigned value):id(value){}
    ~Connection(){if(leases||running)std::abort();++destroyed;}
    auto usable() const noexcept->bool{return accepting;}
    auto available() const noexcept->bool{return accepting&&leases<2;}
    auto acquired() noexcept->void{++leases;}
    auto released() noexcept->void{--leases;}
    auto cancel() noexcept->void{accepting=false;++cancels;}
    auto stop() noexcept->void{accepting=false;++stops;}
    auto drained() const noexcept->bool{return !running&&!leases;}
};
static auto require(bool value,std::string_view name)->void{if(!value)throw std::runtime_error(std::string(name));}
int main(){try{
    using Pool=net::ConnectionPool<Connection,true>;
    Pool pool({.max_sessions=3});auto c0=pool.reserve();require(bool(c0),"reserve0");
    auto first=std::make_unique<Connection>(0);auto* p0=first.get();auto a=c0->commit(std::move(first));require(bool(a),"commit0");
    auto b=pool.acquire();require(b&&b->connection().id==0&&p0->leases==2,"two leases share physical connection");
    require(!pool.acquire(),"physical RPC slot bounded");auto c1=pool.reserve();require(bool(c1)&&!pool.reserve(),"creation counts toward global business cap");
    auto second=std::make_unique<Connection>(1);auto* p1=second.get();auto c=c1->commit(std::move(second));require(bool(c),"commit1");
    require(!pool.acquire()&&!pool.reserve(),"global max-sessions3 counts business leases");
    a->reset();require(p0->leases==1&&!p0->cancels,"returning one shared lease keeps other business alive");
    auto d=pool.acquire();require(d&&d->connection().id==1,"newest available connection retained");require(!pool.acquire(),"global bound remains exact");
    p1->accepting=false;c->reset();d->reset();require(p1->cancels==1&&!p1->stops&&p1->leases==0,"GOAWAY retirement is soft and one-shot");
    pool.reap(net::PoolClock::now());require(pool.size()==2&&!Connection::destroyed,"running root keeps retired connection alive");
    p1->running=false;pool.reap(net::PoolClock::now());require(pool.size()==1&&Connection::destroyed==1,"retired root reaped after drain");
    auto e=pool.acquire();require(e&&e->connection().id==0&&p0->leases==2,"healthy old connection reused");
    pool.stop();require(p0->stops==1&&p0->cancels==1&&!pool.drained()&&!pool.acquire()&&!pool.reserve(),"hard worker stop preserves outstanding leases");
    b->reset();e->reset();require(!pool.drained()&&p0->leases==0,"physical run root still pending");
    p0->running=false;pool.reap(net::PoolClock::now());require(pool.drained()&&!pool.size()&&Connection::destroyed==2,"all physical owners naturally destroyed");
    // Unbounded carriers + unbounded leases (max_sessions=0, max_leases=0)
    Pool unbounded({.max_sessions=0,.max_leases=std::size_t{0}});
    std::vector<Connection*> raw;std::vector<Pool::Lease> held;
    for(unsigned i=0;i<4;++i){
        auto cr=unbounded.reserve();require(bool(cr),"unbounded reserve");
        auto conn=std::make_unique<Connection>(100+i);raw.push_back(conn.get());
        auto l0=cr->commit(std::move(conn));require(bool(l0),"unbounded commit");
        auto l1=unbounded.acquire();require(l1&&l1->connection().id==100+i,"unbounded shared lease");
        held.push_back(std::move(*l0));held.push_back(std::move(*l1));
    }
    require(held.size()==8&&unbounded.size()==4,"8 leases across 4 carriers with unbounded limits");
    unbounded.stop();held.clear();
    for(auto* p:raw)p->running=false;
    unbounded.reap(net::PoolClock::now());require(unbounded.drained()&&!unbounded.size(),"unbounded pool drained");
    using namespace std::chrono_literals;
    {
        Pool changing({.max_sessions=2,.max_leases=0,.rotation_interval=1h});
        auto initial = changing.reserve();
        auto active = initial->commit(std::make_unique<Connection>(20));
        auto& old = active->connection();
        changing.trim_idle();
        auto shared = changing.acquire();
        require(shared && &shared->connection() == &old, "memory trim preserves live carrier");
        auto pending = changing.reserve();
        require(bool(pending), "reserve before network change");
        changing.reset_network();
        require(!old.cancels && !changing.acquire(), "old path can drain but cannot accept new streams");
        auto late = std::make_unique<Connection>(21);
        auto rejected = pending->commit(std::move(late));
        require(!rejected && late && rejected.error() == net::PoolError::closed, "late dial retains caller ownership");
        late->running=false;
        pending->reset();
        active->reset();
        require(!old.cancels, "sibling lease keeps carrier alive");
        shared->reset();
        require(old.cancels == 1, "last old lease retires carrier");
        old.running=false;
        changing.trim_idle();
        require(!changing.size() && changing.drained(), "network reset drained");
    }
    {
        Pool changes({.max_sessions=0});
        std::vector<Pool::Lease> active;
        for (unsigned i=0; i<32; ++i) {
            auto slot=changes.reserve();
            auto lease=slot->commit(std::make_unique<Connection>(100+i));
            lease->connection().running=false;
            active.push_back(std::move(*lease));
        }
        changes.reset_network();
        for (unsigned i=0; i<32; ++i) {
            active[i].reset();
            require(changes.size()==31-i, "drained old path removed at last release");
        }
    }
    Pool rotating({.max_sessions=1,.max_leases=0,.rotation_interval=1s});
    auto start=net::PoolClock::now();
    auto slot=rotating.reserve(start);
    require(bool(slot),"reserve rotation slot");
    auto original=slot->commit(std::make_unique<Connection>(8),start);
    auto before=rotating.acquire(0,start+999ms);
    require(original&&before,"share before deadline");
    auto& old=original->connection();
    original->reset();
    require(!rotating.acquire(0,start+1s)&&!old.cancels,"drain at deadline without interrupting lease");
    auto replacement=rotating.reserve(start+1s);
    require(bool(replacement),"draining carrier frees capacity");
    auto next=replacement->commit(std::make_unique<Connection>(9),start+1s);
    require(next&&next->connection().id==9,"replacement committed");
    before->reset();
    require(old.cancels==1,"retire once on last release");
    old.running=false;
    auto& current=next->connection();
    next->reset();
    rotating.reap(start+2s);
    require(current.cancels==1,"idle carrier expires");
    current.running=false;
    rotating.stop();
    rotating.reap(start+2s);
    require(rotating.drained(),"rotated carriers drained");
    std::println("shared pool physical slots, global business cap, unbounded mode, soft GOAWAY, hard stop and drain passed; exclusive-size={} shared-size={} lease-size={}",sizeof(net::ConnectionPool<Connection>),sizeof(Pool),sizeof(Pool::Lease));return 0;
}catch(std::exception const& error){std::println("{}",error.what());return 1;}}
