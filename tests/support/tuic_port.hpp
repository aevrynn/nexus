#pragma once

namespace tuic_test {
    namespace t = tuic_plugin;
    namespace qa = relay::quic_app;
    using Data = std::vector<std::uint8_t>;
    constexpr auto handshake = 1'000'000ULL;

    inline auto target(std::uint8_t family, t::Bytes host, std::uint16_t port, std::uint8_t network = NX_UDP)
        -> nx_destination {
        if (host.size() > 255) throw std::runtime_error("oversized TUIC test address");
        nx_destination dst{.network=network,.family=family,.length=static_cast<std::uint8_t>(host.size()),.port=port};
        std::ranges::copy(host,dst.host);
        return dst;
    }

    inline auto domain(std::string_view host, std::uint16_t port) -> nx_destination {
        return target(0,{reinterpret_cast<std::uint8_t const*>(host.data()),host.size()},port);
    }

    inline auto same(nx_destination const& a, nx_destination const& b) -> bool {
        return a.family == b.family && a.port == b.port && a.length == b.length &&
            !std::memcmp(a.host,b.host,a.length);
    }

    inline auto profile(bool server, std::string_view uuid, std::string_view pass, std::string_view fields = {})
        -> std::unique_ptr<qa::Binding> {
        auto authentication = server
            ? std::format(R"(user "u1" uuid-file="{}" password-file="{}")",uuid,pass)
            : std::format(R"(uuid-file "{}"; password-file "{}")",uuid,pass);
        auto block = config::PluginSpec::parse_options(
            std::format("authentication {{ {}; }}\n{}\n",authentication,fields));
        if (!block) throw std::runtime_error(block.error());
        auto bound = qa::Binding::load(
            {.library="builtin:tuic",.structured_options=std::move(*block)},server,nullptr);
        if (!bound) throw std::runtime_error(bound.error());
        return std::move(*bound);
    }

    // Synchronous host for testing the QUIC application table. The plugin
    // owns framing, authentication, flow generations and stream state.
    struct Port {
        std::uint64_t now = handshake;
        std::size_t reserved{}, resets{}, held{}, released{}, published{}, tickets{}, credit{};
        nx_quic_credit available{128,128};
        nx_quic_window expanded{};
        nx_quic_stream current{};
        nx_destination tcp{};
        std::vector<nx_quic_flow> routed, closed;
        std::vector<Data> writes, packets, received;
        Data exporter;
        std::string user;
        int deliver_result{}, publish_result{};
        bool deny{}, reject_output{};

        static auto state(void* ctx) -> Port& { return *static_cast<Port*>(ctx); }
        static auto packet(void* ctx,std::int64_t,nx_quic_bytes header,nx_quic_bytes payload) -> int {
            auto& self = state(ctx);
            if (self.reject_output) return NX_QUIC_BLOCKED;
            auto& bytes = self.packets.emplace_back(header.data,header.data + header.size);
            if (payload.size) bytes.insert(bytes.end(),payload.data,payload.data + payload.size);
            return NX_QUIC_OK;
        }

        nx_quic_forward_v1 forward{
            .version=NX_QUIC_FORWARD_ABI,.size=sizeof(nx_quic_forward_v1),
            .admit=[](void* p,char const* name,std::size_t length) -> int {
                state(p).user.assign(name,length);
                return state(p).deny ? NX_QUIC_DENIED : NX_QUIC_OK;
            },
            .publish=[](void* p,std::uint32_t,std::uint64_t,int) -> int {
                ++state(p).published;
                return state(p).publish_result;
            },
            .route_tcp=[](void* p,std::int64_t,nx_quic_target target) -> int {
                state(p).tcp = *target.address;
                return NX_QUIC_OK;
            },
            .ready=[](void*,std::int64_t,int result) -> int { return result; },
            .route_udp=[](void* p,nx_quic_flow flow,nx_quic_target,std::uint32_t) -> int {
                state(p).routed.push_back(flow);
                return NX_QUIC_OK;
            },
            .deliver=[](void* p,nx_quic_flow,nx_quic_target,nx_quic_bytes bytes) -> int {
                auto& self = state(p);
                if (self.deliver_result) return self.deliver_result;
                auto& data = self.received.emplace_back();
                if (bytes.size) data.assign(bytes.data,bytes.data + bytes.size);
                return NX_QUIC_OK;
            },
            .close_udp=[](void* p,nx_quic_flow flow) { state(p).closed.push_back(flow); },
            .available=[](void* p) { return state(p).available; },
            .expand=[](void* p,nx_quic_window const* increase) -> int {
                state(p).expanded = *increase;
                return NX_QUIC_OK;
            },
            .reserve=[](void* p,std::size_t bytes,std::size_t) { state(p).reserved = bytes; },
            .ticket=[](void* p,std::uint32_t,std::uint32_t count) -> int {
                state(p).tickets += count;
                return NX_QUIC_OK;
            },
            .hold=[](void* p,std::int64_t) -> int { ++state(p).held; return NX_QUIC_OK; },
            .now_ns=[](void* p) { return state(p).now; }
        };
        nx_quic_port_v1 port{
            .version=NX_QUIC_PORT_ABI,.size=sizeof(nx_quic_port_v1),.context=this,
            .open=[](void* p,std::uint32_t flags) {
                auto& next = state(p).current;
                next.id = (flags & NX_QUIC_UNIDIRECTIONAL) ? 2 : 0;
                return &next;
            },
            .write=[](void* p,std::int64_t,nx_quic_bytes bytes,std::uint32_t,std::size_t* accepted) -> int {
                if (bytes.size) state(p).writes.emplace_back(bytes.data,bytes.data + bytes.size);
                *accepted = bytes.size;
                return NX_QUIC_OK;
            },
            .reset=[](void* p,std::int64_t,std::uint64_t) -> int { ++state(p).resets; return NX_QUIC_OK; },
            .datagram_limit=[](void*,std::int64_t) -> std::size_t { return 1200; },
            .datagram=packet,
            .export32=[](void* p,nx_quic_bytes label,nx_quic_bytes context,std::uint8_t* out) -> int {
                auto key = tls::export_keying_material(crypto::Hash::sha256,state(p).exporter,
                    {reinterpret_cast<char const*>(label.data),label.size},{context.data,context.size},32);
                if (!key) return NX_QUIC_ERROR;
                std::ranges::copy(key->view(),out);
                return NX_QUIC_OK;
            },
            .forward=&forward,.write_record=packet
        };
        qa::Binding const& binding;
        nx_quic_application_v1 const& app;
        nx_quic_tunnel_v1 const& tunnel;
        void* connection{};

        explicit Port(qa::Binding const& b, t::Bytes secret = {})
            : exporter(secret.begin(),secret.end()), binding(b), app(*b.application), tunnel(*b.tunnel) {
            if (exporter.empty()) exporter.resize(32,0x37);
            connection = app.create(b.configuration,b.server ? NX_INBOUND : NX_OUTBOUND,&port,now);
            if (!connection) throw std::runtime_error("TUIC application creation failed");
        }
        Port(Port const&) = delete;
        auto operator=(Port const&) -> Port& = delete;
        ~Port() {
            (void)app.signal(connection,NX_QUIC_STOPPING,now,0);
            app.destroy(connection);
        }
        auto signal(std::uint32_t event = NX_QUIC_HANDSHAKE_DONE) -> int {
            return app.signal(connection,event,now,65535);
        }
        auto event(nx_quic_stream& stream,std::uint32_t kind,std::uint64_t offset = 0,std::uint64_t value = 0) -> int {
            return app.stream_event(connection,&stream,kind,offset,value);
        }
        auto data(nx_quic_stream& stream,t::Bytes input,std::uint32_t flags,std::uint64_t offset = 0) -> int {
            credit = 0;
            return app.data(connection,&stream,offset,t::view(input),flags,&credit);
        }
        auto command(t::Bytes bytes) -> int {
            nx_quic_stream stream{2,nullptr};
            auto rc = data(stream,bytes,NX_QUIC_UNIDIRECTIONAL | NX_QUIC_END);
            (void)event(stream,NX_QUIC_STREAM_DESTROY);
            return rc;
        }
        auto datagram(t::Bytes bytes) -> int { return app.datagram(connection,-1,t::view(bytes),now); }
        auto open(nx_destination target, nx_quic_flow& flow) -> int {
            std::uint32_t flags{};
            std::int64_t stream = -1;
            return tunnel.open_outbound(connection,&target,&stream,&flow,&flags,now);
        }
        auto send(nx_quic_flow flow,nx_destination const& dst,t::Bytes bytes) -> int {
            return tunnel.send(connection,flow,&dst,t::view(bytes),now);
        }
    };
}
