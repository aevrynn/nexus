namespace {
    auto bind_fixture(cli::tailscale_endpoint::EndpointServices& service) -> tailscale::Config& {
        namespace mg=tailscale::management;
        static constexpr nx_protocol_v4 descriptor{.release=mg::release};
        static constexpr nx_mesh_v1 mesh{
            .version=NX_MESH_PORT_ABI,.size=sizeof(nx_mesh_v1),
            .query=mg::query,.metadata=mg::metadata,.status=mg::status,.known_key=mg::known_key,
            .cert_get=mg::cert_get,.cert_store=mg::cert_store,.set_txt=mg::set_txt};
        auto cfg=std::make_unique<tailscale::Config>(tailscale::Services{mesh_fixture::keys(),mesh_fixture::port()},0);
        auto binding=std::make_shared<cli::tailscale_endpoint::Binding>(&descriptor,nullptr,&mesh,cfg.get(),0);
        auto* state=cfg.release();
        service.bind(std::move(binding));
        return *state;
    }
    auto test_dns_wake_detach() -> void {
        struct Counts {
            std::atomic<unsigned> wakes{},accepted{},completed{};
        } counts;
        nx_mesh_host_v1 host{.signal=[](void* p,std::size_t slot) {
            require(slot==tailscale::control_slot,"wake control slot");
            ++static_cast<Counts*>(p)->wakes;
        }};
        cli::tailscale_endpoint::EndpointServices svc("ts-b-h3");
        auto& config=bind_fixture(svc);
        auto binding=svc.binding();
        config.requests.admit(host,&counts);
        auto submit=[&] {
            auto rc=binding->mesh->set_txt(binding->configuration,tailscale::text("node.ts.net"),
                tailscale::text("token"),tailscale::never,[](void* p,int status,unsigned) {
                    require(status==NX_MESH_DISCONNECTED,"drained DNS request disconnected");
                    ++static_cast<Counts*>(p)->completed;
                },&counts);
            if (!rc) ++counts.accepted;
            return rc;
        };
        require(!submit(),"DNS queue admitted");
        std::jthread t1([&] { for (int i=0;i<64;++i) (void)submit(); });
        std::jthread t2([&] {
            for (int i=0;i<32;++i) {
                config.requests.drain();
                config.requests.admit(host,&counts);
            }
            config.requests.drain();
        });
        t1.join();
        t2.join();
        auto before=counts.wakes.load();
        require(submit()!=0 && counts.wakes.load()==before && before==counts.accepted.load() &&
                before==counts.completed.load(),"detached DNS queue rejects work and completes every accepted job once");
    }

    auto test_registry_reload() -> void {
        auto& reg = cli::tailscale_endpoint::EndpointRegistry::instance();
        auto s1 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
        auto s2 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
        auto s3 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
        std::optional<cli::tailscale_endpoint::EndpointRegistry::Registration> r1 = reg.register_endpoint("ts-stage-test", s1);
        {
            cli::tailscale_outbound::ScopedRegistryStaging aborted;
            auto r2 = reg.register_endpoint("ts-stage-test", s2);
            require(reg.find("ts-stage-test") == s1, "B-M1 staged candidate does not overwrite active entry before commit");
        }
        require(reg.find("ts-stage-test") == s1, "B-M1 aborted reload staging leaves live entry intact");
        {
            cli::tailscale_outbound::ScopedRegistryStaging failed;
            auto candidate=std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-stage-test");
            auto pending=reg.register_endpoint("ts-stage-test",candidate);
            candidate->expect_startup();
            std::jthread worker([&] { candidate->mark_startup_failed("bootstrap failed"); });
            auto ready=failed.prepare_commit();
            require(!ready && ready.error().contains("bootstrap failed") && reg.find("ts-stage-test")==s1,
                    "startup failure keeps previous generation");
            auto& config=bind_fixture(*candidate);
            config.login_required(true,"https://login.example/");
            (void)config.withdraw();
            auto binding=candidate->binding();
            nx_mesh_status status{};
            binding->mesh->status(binding->configuration,&status,nullptr,nullptr);
            require(status.needs_login && !status.connected,"transport interruption preserves interactive authorization");
        }
        std::optional<cli::tailscale_endpoint::EndpointRegistry::Registration> r3;
        {
            cli::tailscale_outbound::ScopedRegistryStaging committed;
            r3 = reg.register_endpoint("ts-stage-test", s3);
            require(reg.find("ts-stage-test") == s1, "B-M1 still active until commit()");
            committed.commit();
        }
        require(reg.find("ts-stage-test") == s3, "B-M1 commit() promotes staged entry");
        r1.reset();
        require(reg.find("ts-stage-test") == s3, "B-M1 stale generation dtor does not evict newer entry");
        r3.reset();
        require(reg.find("ts-stage-test") == nullptr, "B-M1 matching generation dtor unregisters cleanly");
    }

    auto test_system_endpoint_rejected() -> void {
        config::TailscaleEndpoint sys_ep{};
        sys_ep.l3.system = true;
        auto sys_srv = relay::Server::create_routing_only();
        require(sys_srv.has_value(), "routing server for B-M12");
        auto ok = cli::tailscale_outbound::prepare_one(**sys_srv, sys_ep, "ts-sys", nullptr);
        require(!ok.has_value(), "B-M12 reject Tailscale system=true in userspace prepare_one");
    }
}
