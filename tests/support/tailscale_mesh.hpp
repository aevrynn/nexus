namespace {
    auto test_tailscale_mesh_pump() -> void {
        struct Port {
            std::uint64_t revision=1;
            std::size_t limit=32;
            std::vector<std::uint8_t> submitted;
            std::vector<std::size_t> exits;
            static auto send(void* context,std::size_t view,std::uint64_t generation,nx_ip_packet const* batch,
                             std::size_t count,std::uint64_t) -> int {
                auto& port=*static_cast<Port*>(context);
                require(port.revision==generation && count<=32,"batch revision and maximum size");
                auto n=std::min(port.limit,count);
                for (auto const& packet:std::span(batch,n)) {
                    require(packet.family==4 && packet.length,"IP packet view");
                    port.exits.push_back(view);
                    port.submitted.push_back(packet.data[packet.length-1]);
                }
                return static_cast<int>(n);
            }
        } port;
        nx_ip_port_v1 ip{.send_ip=[](void* ctx,std::uint64_t rev,nx_ip_packet const* packets,
                                     std::size_t count,std::uint64_t now) {
            return Port::send(ctx,0,rev,packets,count,now);
        }};
        nx_mesh_v1 mesh{.send_view=Port::send};
        cli::tailscale_endpoint::Binding binding(nullptr,&ip,&mesh,nullptr,0);
        cli::tailscale_endpoint::UserspaceLink link;
        auto wake=[](void* ctx) noexcept { ++*static_cast<unsigned*>(ctx); };
        unsigned tx=0,rx=0;
        auto publish=[&] {
            nx_ip_prefix local{{4,{100,64,0,1}},32};
            require(link.publish({.revision=port.revision,.mtu=1280,.addresses=&local,.address_count=1}),
                    "publish mesh network lease");
        };
        publish();
        link.set_wake(wake,&tx);
        auto worker=link.bind_worker(wake,&rx);
        require(worker && link.network(),"bind mesh test worker");
        auto revision=link.network()->revision;
        auto packet=make_ipv4_udp({100,64,0,1},{100,64,0,9},12000,53,"x");
        auto send=[&](unsigned seq) {
            packet.back()=static_cast<std::uint8_t>(seq);
            require(link.send(worker->worker_id,revision,packet),"enqueue mesh packet");
        };
        auto pump=[&] { return link.pump(binding,&port,1); };
        send(0);
        require(tx==1 && pump()==1 && !pump(),"single wake drives the final packet and then sleeps");
        for (unsigned n=1;n<=65;++n) send(n);
        require(tx==2 && pump()==32 && pump()==32 && pump()==1 && !pump(),"one wake drains 65 packets");
        require(port.submitted.size()==66,"entire burst accepted");
        for (unsigned n=0;n<66;++n) require(port.submitted[n]==n,"mesh burst FIFO");
        send(66);
        send(67);
        port.limit=0;
        require(!pump() && !pump(),"queue pressure does not self-schedule");
        port.limit=1;
        require(pump()==1 && port.submitted.back()==66,"only accept the declared prefix");
        port.limit=32;
        require(pump()==1 && !pump() && port.submitted.size()==68 && port.submitted.back()==67,
                "resume unaccepted suffix exactly once");
        send(68);
        port.limit=0;
        require(!pump(),"retain a blocked packet");
        auto reply=make_ipv4_udp({100,64,0,9},{100,64,0,1},53,12000,"r");
        std::array<nx_ip_packet,33> batch;
        batch.fill({reply.data(),reply.size(),4});
        require(!link.receive(port.revision+1,batch) && link.receive(port.revision,batch)==33 && rx==1,
                "blocked sends do not stall batched replies or admit stale generations");
        auto expected=reply;
        std::ranges::fill(reply,0);
        std::array<std::vector<std::uint8_t>,1> first;
        require(link.drain_worker(worker->worker_id,revision,first)==1 && first.front()==expected,
                "worker packet remains valid after the borrowed storage is reused");
        ++port.revision;
        publish();
        port.limit=32;
        require(!pump() && port.submitted.size()==68 && !link.send(worker->worker_id,revision,packet),
                "new generation discards blocked packet and rejects old producer");
        revision=link.network()->revision;
        require(!link.drain_worker(worker->worker_id,revision,first),"new generation clears unread replies");
        send(70);
        port.limit=0;
        require(!pump(),"retain a blocked packet before withdrawal");
        link.withdraw();
        port.limit=32;
        require(!pump() && port.submitted.size()==68,"withdrawal releases pending ownership");
        link.unbind_worker(worker->worker_id);
        publish();
        revision=link.network()->revision;
        auto east=link.bind_worker(nullptr,nullptr,1);
        auto west=link.bind_worker(nullptr,nullptr,2);
        require(east && west && east->worker_id!=worker->worker_id,"worker reuse has fresh identity");
        port.limit=0;
        require(link.send(east->worker_id,revision,packet) && !pump(),"retain east packet");
        link.unbind_worker(east->worker_id);
        auto north=link.bind_worker(nullptr,nullptr,3);
        require(north && !link.send(east->worker_id,revision,packet),"stale exit cannot submit");
        auto start=port.exits.size();
        require(link.send(west->worker_id,revision,packet) && link.send(north->worker_id,revision,packet),
                "enqueue new exits");
        port.limit=32;
        require(pump()==1 && port.exits.size()==start && pump()==2 &&
                port.exits.size()==start+2 && port.exits[start]==2 && port.exits.back()==3,
                "retired blocked head discarded without changing exit");
        link.unbind_worker(west->worker_id);
        link.unbind_worker(north->worker_id);
        link.set_wake(nullptr,nullptr);
        auto generation=link.changes.generation();
        link.changes.request(7,8);
        link.changes.request(7,8);
        link.changes.request(6,7);
        require(link.changes.generation()==generation+1,"all aliases share one monotonic network generation");
    }

    auto test_tailscale_multi_worker_hub() -> void {
        MeshHub hub(4);
        hub.update_network(MeshHub::Network{
            std::array<std::uint8_t, 4>{100, 64, 0, 1}, std::nullopt, 7});
        auto net = hub.network();
        require(net && net->revision == 1, "MultiWorkerMeshHub initial revision");

        // Verify port ranges are disjoint across all 4 workers.
        std::array<MeshHub::PortRange, 4> ranges{};
        for (std::size_t w = 0; w < 4; ++w) {
            ranges[w] = MeshHub::port_range_for(w, 4);
            require(ranges[w].begin < ranges[w].end, "valid worker port range");
            if (w > 0) require(ranges[w].begin > ranges[w - 1].end, "disjoint worker port ranges");
            require(hub.bind_worker() == w, "register worker");
        }

        // Concurrently submit packets from 4 workers, then inject replies in reverse order
        // and verify ZERO cross-worker packet theft!
        std::array<std::uint8_t, 4> local_ip{100, 64, 0, 1};
        std::array<std::uint8_t, 4> remote_ip{100, 64, 0, 9};
        std::vector<std::thread> senders;
        for (std::size_t w = 0; w < 4; ++w) {
            senders.emplace_back([&, w] {
                for (std::uint16_t k = 0; k < 8; ++k) {
                    auto sport = static_cast<std::uint16_t>(ranges[w].begin + k);
                    auto pkt = make_ipv4_udp(local_ip, remote_ip, sport, 8080, std::format("w{}-{}", w, k));
                    require(hub.send_from_worker(w, net->revision, pkt), "worker send_from_worker");
                }
            });
        }
        for (auto& th : senders) th.join();

        std::size_t popped = 0;
        MeshHub::OutboundPacket out;
        while (hub.pop_outbound(std::span(&out,1))) ++popped;
        require(popped == 32, "all 32 outbound packets drained from hub");

        // Dispatch replies for all 4 workers (reversed order) and check each worker receives ONLY its own!
        for (int w = 3; w >= 0; --w) {
            for (std::uint16_t k = 0; k < 8; ++k) {
                auto dport = static_cast<std::uint16_t>(ranges[static_cast<std::size_t>(w)].begin + k);
                auto reply = make_ipv4_udp(remote_ip, local_ip, 8080, dport, std::format("r{}-{}", w, k));
                require(dispatch(hub,reply), "dispatch_inbound");
            }
        }
        for (std::size_t w = 0; w < 4; ++w) {
            std::size_t got = 0;
            while (auto pkt = hub.receive_for_worker(w, net->revision)) {
                auto dport = static_cast<std::uint16_t>((std::uint16_t((*pkt)[22]) << 8) | (*pkt)[23]);
                require(dport >= ranges[w].begin && dport <= ranges[w].end, "reply delivered to exact owning worker");
                ++got;
            }
            require(got == 8, "each worker received exactly its 8 replies");
        }
    }
}
