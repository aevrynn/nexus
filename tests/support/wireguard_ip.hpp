#pragma once

namespace {
    constexpr std::uint64_t now_ns = 10'000'000'000ULL;
    constexpr std::uint64_t wall_ns = 1'700'000'000'000'000'000ULL;

    auto local_address(std::uint16_t port) noexcept -> nx_socket_address {
        return {{4, {127, 0, 0, 1}}, port};
    }

    auto wireguard_descriptor() -> nx_protocol_v4 const* {
        auto descriptor = relay::module_descriptor("wireguard", NX_ENDPOINT);
        require(descriptor && (*descriptor)->release && nx_ip_port_valid(nx_protocol_ip(*descriptor)) &&
                nx_protocol_ip(*descriptor)->udp, "WireGuard IP plugin");
        return *descriptor;
    }

    auto option_text(std::string_view data) noexcept -> nx_option_text { return {data.data(), data.size()}; }
    auto string_option(std::string_view data, std::size_t file = NX_OPTION_NO_FILE) -> nx_option_value {
        return {.kind = NX_OPTION_STRING, .file = file, .text = option_text(data)};
    }
    auto option(std::string_view name, nx_option_value const& value) -> nx_option_node {
        return {.name = option_text(name), .arguments = &value, .argument_count = 1};
    }

    // File data and the option tree disappear before the worker is created.
    auto prepare_ip(nx_ip_port_v1 const& api, bool receiver, std::size_t count, std::uint16_t port) -> void* {
        using Files = std::array<std::string, 5>;
        Files files;
        Key secret;
        std::iota(secret.begin(), secret.end(), receiver ? 32 : 0);
        files[0] = encoding::encode_base64(secret) + "\r\n";
        auto key = string_option("local", 0);
        nx_option_value demand{.kind = NX_OPTION_BOOL, .file = NX_OPTION_NO_FILE, .boolean = receiver};
        auto local = string_option(receiver ? "10.0.0.1/32" : "10.0.0.2/32");
        std::array<nx_option_node, 7> nodes{option("private-key-file", key), option("on-demand", demand),
                                            option("local-address", local)};
        nx_option_property server[]{
            {option_text("host"), string_option("127.0.0.1")},
            {option_text("port"), {.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = port}}
        };
        std::array<std::array<nx_option_node, 3>, 4> children{};
        std::array<nx_option_value, 4> public_keys{}, routes{};
        std::array<std::string, 4> prefixes;
        for (std::size_t i = 0; i < count; ++i) {
            auto pub = wg_test::public_key(receiver ? 0 : static_cast<unsigned>((i + 1) * 32));
            files[i + 1] = encoding::encode_base64(pub) + "\n";
            public_keys[i] = string_option("remote", i + 1);
            prefixes[i] = std::format("10.0.0.{}/32", receiver ? 2 : i + 1);
            routes[i] = string_option(prefixes[i]);
            children[i] = {nx_option_node{.name = option_text("server"), .properties = server, .property_count = 2},
                           option("peer-public-key-file", public_keys[i]), option("allowed-ips", routes[i])};
            nodes[3 + i] = {.name = option_text("peer"), .children = children[i].data(), .child_count = 3};
        }
        nx_passwords_v1 passwords{NX_PASSWORDS_ABI, sizeof(nx_passwords_v1), &files, count + 1,
            [](void const*, std::size_t, std::uint32_t, std::uint8_t*, std::size_t) { return -1; }};
        nx_options_v1 options{
            .version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1), .nodes = nodes.data(), .count = count + 3,
            .passwords = &passwords, .context = &files,
            .read_file = [](void* context, std::size_t index, nx_option_text* out) {
                *out = option_text((*static_cast<Files*>(context))[index]);
                return 0;
            }
        };
        auto keys = &wg_test::services();
        if (receiver || count > 1)
            require(!api.prepare(keys, &options, NX_IP_DETOUR), "reject multi-peer and on-demand detours");
        auto valid = files[0];
        files[0].front() = '!';
        require(!api.prepare(keys, &options, 0), "reject malformed private key");
        files[0] = std::move(valid);
        return api.prepare(keys, &options, 0);
    }

    struct TestIpPort {
        nx_protocol_v4 const& descriptor = *wireguard_descriptor();
        nx_ip_port_v1 const& api = *nx_protocol_ip(&descriptor);
        nx_ip_udp_v2 const& udp = *api.udp;
        static constexpr std::uint64_t generation = 71;
        std::size_t peer_count;
        std::uint64_t revision = 0, next = 0;
        unsigned wakes = 0;
        std::array<std::array<std::uint8_t, 1500>, 2> payloads{};
        std::array<std::size_t, 2> lengths{};
        std::size_t accepted = 0;
        nx_ip_host_v1 host{
            .version = NX_IP_HOST_ABI, .size = sizeof(nx_ip_host_v1), .context = this,
            .publish = [](void* context, std::uint64_t gen, nx_ip_network const* lease) {
                auto& self = *static_cast<TestIpPort*>(context);
                if (gen != generation || lease->revision != 1 || lease->mtu != 1420 ||
                    lease->address_count != 1 || lease->include_count != self.peer_count ||
                    lease->addresses[0].address.family != 4 || lease->include[0].start.prefix != 32) return -1;
                self.revision = lease->revision;
                return 0;
            },
            .emit_ip = [](void* context, std::uint64_t gen, std::uint64_t rev, nx_ip_packet const* items, std::size_t n) {
                auto& self = *static_cast<TestIpPort*>(context);
                if (gen != generation || rev != self.revision || !n || items->family != 4 ||
                    self.accepted >= self.lengths.size() || items->length > self.payloads.front().size()) return -1;
                auto index = self.accepted++;
                std::ranges::copy_n(items->data, items->length, self.payloads[index].begin());
                self.lengths[index] = items->length;
                return 1;
            },
            .wake = [](void* context, std::uint64_t gen) {
                if (gen == generation) ++static_cast<TestIpPort*>(context)->wakes;
            }
        };
        void* configuration;
        void* worker;

        TestIpPort(std::uint16_t port, bool receiver, std::size_t count = 1)
            : peer_count(count), configuration(prepare_ip(api, receiver, count, port)) {
            require(configuration, "prepare WireGuard configuration");
            nx_destination const* targets{};
            require(udp.destinations(configuration, &targets) == count, "destination count");
            std::array<nx_socket_address, 4> resolved{};
            for (std::size_t i = 0; i < count; ++i) {
                auto const& target = targets[i];
                require(target.network == NX_UDP && target.family == 4 && target.length == 4 &&
                        target.port == port && target.host[0] == 127, "resolved UDP target");
                resolved[i] = local_address(port);
            }
            worker = api.create(configuration, &host, generation);
            require(worker && !revision && !udp.peers_changed(worker, resolved.data(), count, now_ns) && revision == 1,
                    "publish lease after UDP connect");
        }
        TestIpPort(TestIpPort const&) = delete;
        auto operator=(TestIpPort const&) -> TestIpPort& = delete;
        ~TestIpPort() {
            api.stop(worker);
            api.destroy(worker);
            descriptor.release(configuration);
        }

        auto poll(this TestIpPort& self) -> std::span<nx_ip_datagram const> {
            require(!self.api.poll(self.worker, now_ns, wall_ns, &self.next), "poll IP worker");
            nx_ip_datagram const* out{};
            auto n = self.udp.output(self.worker, &out);
            return {out, n};
        }
        auto complete(this TestIpPort& self, std::size_t i = 0, int status = NX_TASK_OK) -> void {
            require(self.udp.valid(self.worker, i) && !self.udp.complete(self.worker, i, 1, status, now_ns) &&
                    !self.udp.valid(self.worker, i), "retire one pending UDP datagram");
        }
        auto receive(this TestIpPort& self, Bytes bytes, std::uint16_t port) -> void {
            nx_ip_datagram datagram{local_address(port), bytes.data(), bytes.size()};
            require(!self.udp.receive(self.worker, &datagram, 1, now_ns), "receive UDP datagram");
        }
    };

    auto send_wire(TestIpPort& from, TestIpPort& to, std::uint16_t source, MessageType expected) -> void {
        auto out = from.poll();
        require(out.size() == 1 && message_type({out[0].data, out[0].length}) == expected, "WireGuard wire type");
        to.receive({out[0].data, out[0].length}, source);
        from.complete();
        require(from.udp.complete(from.worker, 0, 1, NX_TASK_OK, now_ns) < 0, "reject duplicate completion");
    }

    auto test_ip_endpoint() -> void {
        TestIpPort sender(51820, false), receiver(40000, true);
        auto* mesh = static_cast<nx_wireguard_port_v1 const*>(nx_protocol_extension(
            &sender.descriptor, NX_WIREGUARD_EXTENSION, NX_WIREGUARD_PORT_ABI));
        require(nx_wireguard_valid(mesh), "mesh consumer can resolve WireGuard port");
        auto truncated = *mesh;
        --truncated.size;
        require(!nx_wireguard_valid(&truncated), "truncated mesh table rejected");
        require(receiver.poll().empty() && receiver.next == UINT64_MAX, "on-demand idle receiver");
        auto first = udp_packet<4>({10, 0, 0, 2}, {10, 0, 0, 1}, 2000, 8080, "first");
        auto second = udp_packet<4>({10, 0, 0, 2}, {10, 0, 0, 1}, 2000, 8080, "second");
        nx_ip_packet packets[]{{first.data(), first.size(), 4}, {second.data(), second.size(), 4}};
        require(sender.api.send_ip(sender.worker, 0, packets, 2, now_ns) == 0 && !sender.wakes, "stale lease");
        require(sender.api.send_ip(sender.worker, sender.revision, packets, 2, now_ns) == 2 && sender.wakes == 1,
                "one wake for an accepted IP batch");
        send_wire(sender, receiver, 40000, MessageType::initiation);
        send_wire(receiver, sender, 51820, MessageType::response);
        send_wire(sender, receiver, 40000, MessageType::transport);
        send_wire(sender, receiver, 40000, MessageType::transport);
        auto delivered = [&](std::size_t i, Bytes bytes) {
            return receiver.poll().empty() && receiver.accepted == i + 1 &&
                   std::ranges::equal(std::span(receiver.payloads[i]).first(receiver.lengths[i]), bytes);
        };
        require(delivered(0, first) && delivered(1, second), "short emit_ip preserves ordered remainder");

        TestIpPort stopped(51820, false);
        auto pinned = stopped.poll();
        require(pinned.size() == 1 && stopped.api.poll(stopped.worker, now_ns, wall_ns, &stopped.next) < 0,
                "a pending UDP batch cannot be overwritten");
        stopped.api.stop(stopped.worker);
        require(!stopped.udp.valid(stopped.worker, 0) &&
                message_type({pinned[0].data, pinned[0].length}) == MessageType::initiation &&
                !stopped.udp.complete(stopped.worker, 0, 1, NX_TASK_CANCELLED, now_ns), "cancel pinned UDP after stop");
    }
}
