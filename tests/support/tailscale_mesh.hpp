namespace {
    auto test_tailscale_mesh_pump() -> void {
        using Device = tailscale::wireguard_tun::Device;
        using Result = Device::SendResult;
        using Packet = std::vector<std::uint8_t>;
        struct Port {
            std::uint64_t revision = 1;
            Result result = Result::accepted;
            std::vector<std::uint8_t> submitted;
            std::deque<Packet> replies;
            auto userspace_network() const -> std::optional<Device::UserspaceNetwork> {
                return Device::UserspaceNetwork{std::array<std::uint8_t, 4>{100, 64, 0, 1}, {}, revision};
            }
            std::vector<std::string> exits;
            auto submit_ip(Packet const& packet, std::string_view name, std::uint64_t rev) -> Result {
                require(revision == rev, "device revision");
                if (result == Result::accepted) exits.emplace_back(name);
                if (result == Result::accepted) submitted.push_back(packet.back());
                return result;
            }
            auto receive_ip() -> std::optional<Packet> {
                if (replies.empty()) return {};
                auto packet = std::move(replies.front());
                replies.pop_front();
                return packet;
            }
        } port;
        cli::tailscale_endpoint::UserspaceLink link;
        auto wake = [](void* ctx) noexcept { ++*static_cast<unsigned*>(ctx); };
        unsigned tx = 0, rx = 0;
        link.synchronize(port);
        link.set_wake(wake, &tx);
        auto worker = link.bind_worker(wake, &rx);
        require(worker && link.network(), "bind mesh test worker");
        auto revision = link.network()->revision;
        auto packet = make_ipv4_udp({100,64,0,1}, {100,64,0,9}, 12000, 53, "x");
        auto send = [&](unsigned seq) {
            packet.back() = static_cast<std::uint8_t>(seq);
            require(link.send(worker->worker_id, revision, packet), "enqueue mesh packet");
        };
        auto pump = [&](bool blocked = false) {
            Device::PacketProgress progress{.blocked = blocked};
            link.pump(port, progress);
            return progress.repoll;
        };
        send(0);
        require(tx == 1 && pump() && !pump(), "single wake drives the final packet and then sleeps");
        for (unsigned n = 1; n <= 65; ++n) send(n);
        require(tx == 2 && pump() && pump() && pump() && !pump(), "one wake drains 65 packets");
        require(port.submitted.size() == 66, "entire burst accepted");
        for (unsigned n = 0; n < 66; ++n) require(port.submitted[n] == n, "mesh burst FIFO");
        send(66);
        send(67);
        port.result = Result::blocked;
        require(!pump() && !pump(), "queue pressure does not self-schedule");
        port.result = Result::accepted;
        require(!pump(true) && port.submitted.size() == 66, "blocked outer socket parks the FIFO");
        require(pump() && !pump() && port.submitted.size() == 68 &&
                port.submitted[66] == 66 && port.submitted[67] == 67, "resume blocked head once before tail");
        port.result = Result::dropped;
        send(68);
        require(!pump(), "unroutable packet does not self-schedule");
        for (unsigned i = 0; i < 33; ++i)
            port.replies.push_back(make_ipv4_udp({100,64,0,9}, {100,64,0,1}, 53, 12000, "r"));
        auto* first_data = port.replies.front().data();
        require(pump(true) && !pump(true) && rx == 1, "blocked sends do not stall batched replies");
        std::array<std::vector<std::uint8_t>, 1> first;
        require(link.drain_worker(worker->worker_id, revision, first) == 1 && first.front().data() == first_data, "inbound packet ownership moves to worker");
        port.result = Result::blocked;
        send(69);
        require(!pump(), "retain a blocked packet before network change");
        ++port.revision;
        port.result = Result::accepted;
        require(!pump() && port.submitted.size() == 68 && !link.send(worker->worker_id, revision, packet),
                "new generation discards blocked packet and rejects old producer");
        revision = link.network()->revision;
        require(!link.drain_worker(worker->worker_id, revision, first), "new generation clears unread replies");
        send(70);
        port.result = Result::blocked;
        require(!pump(), "retain a blocked packet before withdrawal");
        link.withdraw();
        port.result = Result::accepted;
        require(!pump() && port.submitted.size() == 68, "withdrawal releases pending ownership");
        link.unbind_worker(worker->worker_id);
        link.synchronize(port);
        revision = link.network()->revision;
        auto east = link.bind_worker(nullptr, nullptr, "east");
        auto west = link.bind_worker(nullptr, nullptr, "west");
        require(east && west && east->worker_id != worker->worker_id, "worker reuse has fresh identity");
        port.result = Result::blocked;
        require(link.send(east->worker_id, revision, packet) && !pump(), "retain east packet");
        link.unbind_worker(east->worker_id);
        auto north = link.bind_worker(nullptr, nullptr, "north");
        require(north && !link.send(east->worker_id, revision, packet), "stale exit cannot submit");
        auto start = port.exits.size();
        require(link.send(west->worker_id, revision, packet) && link.send(north->worker_id, revision, packet), "enqueue new exits");
        port.result = Result::accepted;
        require(pump() && port.exits.size() == start + 2 && port.exits[start] == "west" &&
                port.exits.back() == "north", "retired blocked head discarded without changing exit");
        link.unbind_worker(west->worker_id);
        link.unbind_worker(north->worker_id);
        link.set_wake(nullptr, nullptr);
    }

    auto test_tailscale_multi_worker_hub() -> void {
        tailscale::MultiWorkerMeshHub hub(4);
        hub.update_network(tailscale::MultiWorkerMeshHub::Network{
            std::array<std::uint8_t, 4>{100, 64, 0, 1}, std::nullopt, 7});
        auto net = hub.network();
        require(net && net->revision == 1, "MultiWorkerMeshHub initial revision");

        // Verify port ranges are disjoint across all 4 workers.
        std::array<tailscale::MultiWorkerMeshHub::PortRange, 4> ranges{};
        for (std::size_t w = 0; w < 4; ++w) {
            ranges[w] = tailscale::MultiWorkerMeshHub::port_range_for(w, 4);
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
        tailscale::MultiWorkerMeshHub::OutboundPacket out;
        while (hub.pop_outbound(out)) ++popped;
        require(popped == 32, "all 32 outbound packets drained from hub");

        // Dispatch replies for all 4 workers (reversed order) and check each worker receives ONLY its own!
        for (int w = 3; w >= 0; --w) {
            for (std::uint16_t k = 0; k < 8; ++k) {
                auto dport = static_cast<std::uint16_t>(ranges[static_cast<std::size_t>(w)].begin + k);
                auto reply = make_ipv4_udp(remote_ip, local_ip, 8080, dport, std::format("r{}-{}", w, k));
                require(hub.dispatch_inbound(reply), "dispatch_inbound");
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
