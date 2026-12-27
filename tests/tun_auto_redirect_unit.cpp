import std;
import config;
import platform.nftables;
#if defined(__linux__)
import packet.tun_default_policy;
import packet.tun_network_records;
import packet.tun_network_types;
#endif

namespace {
    namespace nft=platform::nftables;
    auto check(bool good,std::string_view label) -> void {
        if (!good) throw std::runtime_error(std::string(label));
    }
    template<class T> auto read(std::span<std::uint8_t const> bytes,std::size_t pos) -> T {
        std::array<std::uint8_t,sizeof(T)> storage;
        check(pos+storage.size()<=bytes.size(),"field bounds");
        std::ranges::copy(bytes.subspan(pos,storage.size()),storage.begin());
        return std::bit_cast<T>(storage);
    }
    auto commands(nft::Transaction const& transaction) -> std::vector<std::uint16_t> {
        std::vector<std::uint16_t> result;
        auto sequence=std::uint32_t(129);
        for (auto pos=std::size_t{};pos<transaction.bytes.size();) {
            auto bytes=std::span(transaction.bytes).subspan(pos);
            auto size=read<std::uint32_t>(bytes,0);
            auto type=read<std::uint16_t>(bytes,4);
            auto flags=read<std::uint16_t>(bytes,6);
            check(size>=20 && size<=bytes.size() && size%4==0,"aligned netlink length");
            check(read<std::uint32_t>(bytes,8)==sequence++,"netlink sequence");
            check(bool(flags&1),"request flag");
            if (type==16 || type==17)
                check(bytes[16]==0 && bytes[18]==0 && bytes[19]==10,"batch fence family and subsystem");
            else check(bytes[16]==1 && (flags&4),"inet operation with ACK");
            result.push_back(type);
            pos+=size;
        }
        check(sequence==transaction.end,"sequence after end");
        return result;
    }
    auto wire() -> void {
        constexpr auto table="nexus_auto_redirect_123";
        nft::Prefix private_ip{4,8,{10}};
        nft::Redirect redirect{.port=32123,.ipv4=true,.ipv6=true,.intercept_dns=true,.socket_mark=42,
            .excludes=std::span(&private_ip,1)};
        auto install=nft::encode(table,&redirect,129);
        check(install.has_value(),"encode install");
        auto result=commands(*install);
        check(result.front()==16 && result[1]==0xa00 && result.back()==17,"creation transaction fences");
        check(std::ranges::count(result,0xa03)==2 && std::ranges::count(result,0xa06)>=12,"both chains and rules");
        auto removal=nft::encode(table,nullptr,129);
        check(removal && commands(*removal)==std::vector<std::uint16_t>{16,0xa02,17},"single atomic DELTABLE");
        check(!nft::encode("inet_filter",nullptr,129),"foreign name rejected");
        redirect.port=0;
        check(!nft::encode(table,&redirect,129),"absent listener rejected");
        auto contains_seq=[](std::span<std::uint8_t const> hay, std::span<std::uint8_t const> needle) {
            return std::ranges::search(hay,needle).begin()!=hay.end();
        };
        auto contains_str=[&](std::span<std::uint8_t const> hay, std::string_view s) {
            return contains_seq(hay,{reinterpret_cast<std::uint8_t const*>(s.data()),s.size()});
        };
        for (bool fib : {false, true}) for (bool v6 : {false, true}) {
            // Verify prerouting orders listener-port guard -> protected/FakeIP -> local_destinations -> intercept_dns -> excludes
            auto local_ip=v6 ? nft::Prefix{6,128,{0x20,1,0xd,0xb8,0,1,0,0,0,0,0,0,0,0,0,1}} : nft::Prefix{4,32,{192,168,1,1}};
            auto fake_ip=v6 ? nft::Prefix{6,96,{0xfd,0x42,0xaa,0xbb}} : nft::Prefix{4,29,{198,18,0,0}};
            auto excluded=v6 ? nft::Prefix{6,32,{0xfd,0x42,0xcc,0xdd}} : private_ip;
            nft::Redirect ordered{.port=32123,.ipv4=!v6,.ipv6=v6,.intercept_dns=true,.socket_mark=42,
                .excludes=std::span(&excluded,1),.protected_destinations=std::span(&fake_ip,1),
                .local_destinations=std::span(&local_ip,1)};
            if (fib) { ordered.local_destinations={}; ordered.fib_local=true; }
            auto enc_ordered=nft::encode(table,&ordered,129);
            check(enc_ordered.has_value(),"encode ordered prerouting");
            std::size_t guard_idx=999, fake_idx=999, dns_idx=999, local_idx=999, excl_idx=999, rule_idx=0;
            auto bytes=[&](nft::Prefix const& p) { return std::span(p.address).first(v6 ? 16 : 4); };
            constexpr std::array<std::uint8_t,4> fib_name{'f','i','b',0};
            auto local_b=fib ? std::span<std::uint8_t const>(fib_name) : bytes(local_ip), fake_b=bytes(fake_ip), excl_b=bytes(excluded);
            constexpr std::array<std::uint8_t,2> port_b{0x7d,0x7b}, dns_b{0,53};
            for (std::size_t pos=0;pos<enc_ordered->bytes.size();) {
                auto msg=std::span(enc_ordered->bytes).subspan(pos);
                auto size=read<std::uint32_t>(msg,0);
                auto type=read<std::uint16_t>(msg,4);
                auto body=msg.first(size);
                if (type==0xa06 && contains_str(body,"prerouting")) {
                    bool is_redir=contains_str(body,std::string_view("redir\0",6));
                    if (!is_redir && contains_seq(body,local_b) && contains_seq(body,port_b)) guard_idx=rule_idx;
                    else if (is_redir && contains_seq(body,fake_b)) fake_idx=rule_idx;
                    else if (is_redir && contains_seq(body,dns_b)) dns_idx=rule_idx;
                    else if (!is_redir && contains_seq(body,local_b)) local_idx=rule_idx;
                    else if (!is_redir && contains_seq(body,excl_b)) excl_idx=rule_idx;
                    ++rule_idx;
                }
                pos+=size;
            }
            check(guard_idx<fake_idx && fake_idx<local_idx && local_idx<dns_idx && dns_idx<excl_idx,
                "prerouting rule order: port guard < fakeip < local_destinations < dns < excludes");
            // Self-port 53 skips intercept_dns rule to prevent redirect loop
            nft::Redirect p32123{.port=32123,.ipv4=!v6,.ipv6=v6,.intercept_dns=true,.socket_mark=42};
            nft::Redirect p53{.port=53,.ipv4=!v6,.ipv6=v6,.intercept_dns=true,.socket_mark=42};
            auto e32123=nft::encode(table,&p32123,129), e53=nft::encode(table,&p53,129);
            check(e32123 && e53 &&
                std::ranges::count(commands(*e53),0xa06)+2==std::ranges::count(commands(*e32123),0xa06),
                "port 53 skips intercept_dns to avoid self-redirect loop");
            // Verify UDP tproxy_prerouting orders port guard < protected/FakeIP < local_destinations < intercept_udp_dns < excludes/includes
            nft::Redirect udp_ordered{.port=32123,.ipv4=!v6,.ipv6=v6,.intercept_dns=true,.intercept_udp_dns=true,
                .socket_mark=42,.excludes=std::span(&excluded,1),.protected_destinations=std::span(&fake_ip,1),
                .local_destinations=ordered.local_destinations,.tproxy_mark=0x4444u,.tproxy_port=15444u,.fib_local=fib};
            auto enc_udp=nft::encode(table,&udp_ordered,129);
            check(enc_udp.has_value(),"encode ordered UDP tproxy_prerouting");
            std::size_t ug_idx=999, ufake_idx=999, udns_idx=999, ulocal_idx=999, uexcl_idx=999, ur_idx=0;
            constexpr std::array<std::uint8_t,2> tport_b{0x3c,0x54}; // 15444
            for (std::size_t pos=0;pos<enc_udp->bytes.size();) {
                auto msg=std::span(enc_udp->bytes).subspan(pos);
                auto size=read<std::uint32_t>(msg,0);
                auto type=read<std::uint16_t>(msg,4);
                auto body=msg.first(size);
                if (type==0xa06 && contains_str(body,"tproxy_prerouting")) {
                    bool is_tp=contains_str(body,std::string_view("tproxy\0",7));
                    if (!is_tp && contains_seq(body,local_b) && contains_seq(body,tport_b)) ug_idx=ur_idx;
                    else if (is_tp && contains_seq(body,fake_b)) ufake_idx=ur_idx;
                    else if (is_tp && contains_seq(body,dns_b)) udns_idx=ur_idx;
                    else if (!is_tp && contains_seq(body,local_b)) ulocal_idx=ur_idx;
                    else if (!is_tp && contains_seq(body,excl_b)) uexcl_idx=ur_idx;
                    ++ur_idx;
                }
                pos+=size;
            }
            check(ug_idx<ufake_idx && ufake_idx<ulocal_idx && ulocal_idx<udns_idx && udns_idx<uexcl_idx,
                "tproxy_prerouting rule order: port guard < fakeip < local_destinations < udp dns < excludes");
            nft::Redirect udp_p53=udp_ordered; udp_p53.tproxy_port=53;
            auto e_udp53=nft::encode(table,&udp_p53,129);
            check(e_udp53 && std::ranges::count(commands(*e_udp53),0xa06)+2==std::ranges::count(commands(*enc_udp),0xa06),
                "tproxy_port 53 skips intercept_udp_dns to avoid self-redirect loop");
        }
        nft::Prefix fake_ip{4,29,{198,18,0,0}};
        // Verify UID range uses byteorder + big-endian bounds on little-endian hosts (1000..1100 = 0x03e8..0x044c).
        nft::UidRange uid_r{1000,1100};
        nft::Redirect uid_cfg{.port=32123,.ipv4=true,.ipv6=false,.socket_mark=42,.exclude_uids=std::span(&uid_r,1)};
        auto enc_uid=nft::encode(table,&uid_cfg,129);
        check(enc_uid.has_value(),"encode uid range");
        constexpr std::array<std::uint8_t,4> be1000{0,0,0x03,0xe8}, be1100{0,0,0x04,0x4c};
        check(contains_seq(enc_uid->bytes,be1000) && contains_seq(enc_uid->bytes,be1100),"uid range uses big-endian bounds");
        if constexpr (std::endian::native==std::endian::little)
            check(contains_str(enc_uid->bytes,std::string_view("byteorder\0",10)),"little-endian uid range emits byteorder expr");
        // Verify staged encoding splits large CIDR sets AND max-selector subchains into <=16 KiB datagrams + atomic commit.
        std::vector<nft::Prefix> many_locals, many_v6;
        for (std::uint8_t i=1; i<=96; ++i) many_locals.push_back({6,128,{0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,i}});
        for (std::uint32_t i=0; i<400; ++i) many_v6.push_back({6,64,{0x20,0x01,0x0d,0xb8,static_cast<std::uint8_t>(i>>7),static_cast<std::uint8_t>((i&0x7f)<<1),0,0}});
        std::array<nft::UidRange,16> max_uids; for (std::size_t i=0;i<16;++i) max_uids[i]={static_cast<std::uint32_t>(1000+i*10),static_cast<std::uint32_t>(1005+i*10)};
        std::array<std::array<std::uint8_t,6>,16> max_macs{}; for (std::size_t i=0;i<16;++i) max_macs[i]={0x02,0,0,0,0,static_cast<std::uint8_t>(i+1)};
        std::array<std::array<char,16>,8> max_ifs{};
        for (std::size_t i=0;i<8;++i) { auto s=std::format("ethiface000000{}",i); std::ranges::copy(s,max_ifs[i].begin()); }
        std::string_view const prod_table="nexus_auto_redirect_0123456789abcdef0123456789abcdef0123456789a"; // max 63 chars
        check(prod_table.size()==63,"max supported 63-char nftables table name");
        nft::Redirect big_cfg{.port=32123,.ipv4=true,.ipv6=true,.intercept_dns=true,.intercept_udp_dns=true,.exclude_mptcp=true,
            .socket_mark=42,.excludes=std::span(many_v6).first(64),.protected_destinations=std::span(&fake_ip,1),
            .local_destinations=many_locals,.includes=std::span(many_v6).subspan(64,301),
            .input_mark=0x2222u,.output_mark=0x1111u,.reset_mark=43,.tproxy_mark=0x4444u,.tproxy_port=15444u,
            .include_uids=max_uids,.exclude_uids=max_uids,.include_interfaces=max_ifs,.exclude_interfaces=max_ifs,
            .include_macs=max_macs,.exclude_macs=max_macs};
        big_cfg.include_mark.emplace(); big_cfg.include_mark->mark=0x10u; big_cfg.include_mark->mask=0xffu;
        big_cfg.exclude_mark.emplace(); big_cfg.exclude_mark->mark=0x20u; big_cfg.exclude_mark->mask=0xffu;
        auto check_seq_and_size=[&](nft::StagedPlan const& plan,std::uint32_t expected_seq,char const* label){
            auto verify_tx=[&](nft::Transaction const& tx){
                check(tx.bytes.size()<=16384,label);
                std::size_t pos=0; std::uint32_t cur=expected_seq;
                while (pos<tx.bytes.size()) {
                    auto bytes=std::span(tx.bytes).subspan(pos);
                    auto len=read<std::uint32_t>(bytes,0), msg_seq=read<std::uint32_t>(bytes,8);
                    auto type=read<std::uint16_t>(bytes,4), flags=read<std::uint16_t>(bytes,6);
                    check(len>=20 && len<=bytes.size() && len%4==0 && msg_seq==cur++,label);
                    if (pos==0) check(type==16,label);
                    else if (pos+len==tx.bytes.size()) check(type==17,label);
                    else check((flags&4)!=0,label);
                    pos+=len;
                }
                check(cur==tx.end && pos==tx.bytes.size(),label);
                expected_seq=tx.end;
            };
            for (auto const& tx : plan.setup) verify_tx(tx);
            verify_tx(plan.commit);
        };
        auto staged_start=nft::encode_staged(prod_table,big_cfg,129,0,{},{},false,false);
        check(staged_start && staged_start->setup.size()>=9 && staged_start->chain_names.size()==4 && staged_start->set_names.size()==3,"staged start splits max-selector subchains & sets");
        check_seq_and_size(*staged_start,129,"staged start datagrams <= 16 KiB with contiguous seq");
        auto staged_rep=nft::encode_staged(prod_table,big_cfg,staged_start->commit.end,4294967295u,staged_start->chain_names,staged_start->set_names,true,true);
        check(staged_rep && staged_rep->setup.size()>=9 && staged_rep->set_names[0]!=staged_start->set_names[0] &&
              staged_rep->chain_names[0]!=staged_start->chain_names[0],"staged replace splits max-selector subchains & swaps generation");
        check_seq_and_size(*staged_rep,staged_start->commit.end,"staged replace datagrams <= 16 KiB with contiguous seq");
    }

    auto configuration() -> void {
        auto parse=[](std::string_view fields) {
            return config::parse_kdl(std::format(R"kdl(schema-version 1
role "client"
inbounds {{
    inbound "tun" type="tun" {{
        inet4-address "198.51.100.1/32"
        {}
    }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)kdl",fields));
        };
        auto enabled=parse("auto-route #true; auto-redirect #true");
        check(enabled && enabled->inbounds[0].tun->strict_route && enabled->inbounds[0].tun->socket_mark,
            "auto-redirect implies strict route");
        auto disabled=parse("auto-route #true");
        check(disabled && !disabled->inbounds[0].tun->auto_redirect,"opt in only");
        for (auto spec:{"auto-redirect #true","auto-route #true; auto-redirect #true; device-fd 4",
             "auto-route #true; auto-redirect #true; strict-route #false",
             "auto-route #true; auto-redirect #true; connect-ip-outbound \"peer\"",
             "auto-route #true; auto-redirect #true; auto-redirect #false","auto-redirect \"true\""})
            check(!parse(spec),spec);
        // Wave 30D + Wave 4B-1: auto-redirect combined with route-address-set, route-address, TPROXY mark, MAC filters, udp-mapping
        auto combined=config::parse_kdl(R"kdl(schema-version 1
role "client"
inbounds {
    inbound "tun" type="tun" {
        inet4-address "198.51.100.1/32"
        inet6-address "2001:db8:1::1/128"
        auto-route #true
        auto-redirect #true
        auto-redirect-tproxy-mark 0x4444
        auto-redirect-tproxy-port 15444
        include-mac-address "aa:bb:cc:dd:ee:01"
        exclude-mac-address "11-22-33-44-55-66"
        route-address "192.0.2.0/24"
        route-address "192.0.2.42/24"
        route-address-set "rs"
        udp-mapping "address-dependent"
    }
}
outbounds { outbound "direct" type="direct"; }
routing {
    rulesets { "rs" format="kdl" path="rs.kdl"; }
    final "direct"
}
)kdl");
        check(combined.has_value(),"auto-redirect + route-address-set + route-address + tproxy-mark + MAC + udp-mapping accepted");
        auto const& ct=*combined->inbounds[0].tun;
        check(ct.udp_mapping==config::UdpNatBehavior::address_dependent && ct.route_includes.size()==1 && ct.route_address_sets.size()==1 &&
            ct.extra.auto_redirect_tproxy_mark==0x4444u && ct.extra.auto_redirect_tproxy_port==15444u &&
            ct.extra.include_mac_addresses.size()==1 && ct.extra.include_mac_addresses[0][5]==0x01u &&
            ct.extra.exclude_mac_addresses.size()==1 && ct.extra.exclude_mac_addresses[0][0]==0x11u,
            "parsed Wave 30D/4B-1 TUN fields and deduplicated equivalent route-address CIDRs");
        check(!parse("auto-route #true; include-mac-address \"aa:bb:cc:dd:ee:01\""),"MAC filter requires auto-redirect");
        check(!parse("auto-route #true; auto-redirect #true; include-mac-address \"bad\""),"invalid MAC rejected");
        check(!parse("auto-route #true; auto-redirect-tproxy-mark 0x4444"),"tproxy-mark requires auto-redirect");
        check(!parse("auto-route #true; auto-redirect #true; auto-redirect-tproxy-mark 0"),"zero tproxy-mark rejected");
        check(!parse("auto-route #true; auto-redirect-tproxy-port 15444"),"tproxy-port requires auto-redirect");
        check(!parse("auto-route #true; auto-redirect #true; auto-redirect-tproxy-port 0"),"zero tproxy-port rejected");
        // Wave 30D: include-package & mutual exclusion with exclude-package & >64 packages/CIDRs
        std::string pkgs;
        for (int i=0;i<80;++i) pkgs+=std::format("include-package \"com.example.app{}\"\n",i);
        auto inc_pkg=parse(pkgs);
        check(inc_pkg && inc_pkg->inbounds[0].tun->include_packages.size()==80,"include-package supports unbounded package lists (>64)");
        check(!parse("include-package \"com.example.a\"; exclude-package \"com.example.b\""),"include/exclude-package mutually exclusive");
        check(!parse("auto-route #true; strict-route #true; include-package \"com.example.a\""),"include-package rejected with strict-route");
        check(!parse("gso #true"),"deleted gso rejected");
        check(!parse("vnet-hdr #true"),"deleted vnet-hdr rejected");
        check(!parse("endpoint-independent-nat #false"),"deleted endpoint-independent-nat rejected");
        // Wave 30D: >64 direct route-address and route-exclude CIDRs + duplicate CIDR deduplication
        std::string many_cidrs="auto-route #true; strict-route #true\n";
        for (int i=0;i<90;++i) {
            many_cidrs+=std::format("route-address \"198.18.{}.0/24\"\n",i);
            many_cidrs+=std::format("route-exclude \"198.19.{}.0/24\"\n",i);
        }
        many_cidrs+="route-address \"198.18.0.0/24\"\nroute-exclude \"198.19.0.5/24\"\n";
        auto big_cfg=parse(many_cidrs);
        check(big_cfg && big_cfg->inbounds[0].tun->route_includes.size()==90 &&
            big_cfg->inbounds[0].tun->route_excludes.size()==90,">64 route-address/route-exclude parsed and deduplicated");
        // Wave 30D: nftables interval sets (>64 excludes + includes), UDP TPROXY lo-order, iiftype ether, atomic replace
        std::vector<nft::Prefix> big_exc, big_inc;
        for (int i=0;i<80;++i) {
            big_exc.push_back({4,24,{198,19,static_cast<std::uint8_t>(i),0}});
            big_inc.push_back({4,24,{198,18,static_cast<std::uint8_t>(i),0}});
        }
        std::array<std::array<std::uint8_t,6>,1> inc_mac{{{0xaa,0xbb,0xcc,0xdd,0xee,0x01}}};
        std::array<std::array<std::uint8_t,6>,1> exc_mac{{{0x11,0x22,0x33,0x44,0x55,0x66}}};
        nft::Redirect full_rd{
            .port=32123,.ipv4=true,.ipv6=true,.intercept_dns=true,.socket_mark=42,
            .excludes=big_exc,.includes=big_inc,.tproxy_mark=0x4444u,.tproxy_port=15444u,
            .include_macs=inc_mac,.exclude_macs=exc_mac
        };
        auto enc_full=nft::encode("nexus_auto_redirect_w30d",&full_rd,129,false);
        check(enc_full.has_value(),"encode full Wave 30D nftables");
        auto full_cmds=commands(*enc_full);
        check(std::ranges::count(full_cmds,0xa09)==2,"NEWSET emitted for excl_v4 and incl_v4");
        check(std::ranges::count(full_cmds,0xa0c)>=2,"NEWSETELEM emitted for interval sets");
        check(std::ranges::count(full_cmds,0xa03)==4,"4 chains emitted (output, prerouting, tproxy_output, tproxy_prerouting)");
        auto has_bytes=[](std::span<std::uint8_t const> hay, std::string_view needle) {
            auto n=std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(needle.data()),needle.size());
            return std::ranges::search(hay,n).begin()!=hay.end();
        };
        check(has_bytes(enc_full->bytes,"lookup") && has_bytes(enc_full->bytes,"tproxy") &&
            has_bytes(enc_full->bytes,"incl_v4") && has_bytes(enc_full->bytes,"excl_v4"),
            "nftables encodes lookup sets and tproxy expressions");
        check(std::ranges::search(enc_full->bytes,inc_mac[0]).begin()!=enc_full->bytes.end() &&
            std::ranges::search(enc_full->bytes,exc_mac[0]).begin()!=enc_full->bytes.end(),
            "nftables encodes include/exclude Ethernet MAC bytes");
        // Verify tproxy_prerouting places marked loopback tproxy rule BEFORE iifname=="lo" bypass, and MAC rules guard with iiftype==ARPHRD_ETHER
        std::size_t tp_lo_divert=999, tp_lo_bypass=999, tp_idx=0;
        bool saw_iiftype_guard=false;
        constexpr std::array<std::uint8_t,16> lo_name{'l','o'};
        constexpr std::array<std::uint8_t,4> iiftype_attr{0,0,0,8}; // NFT_META_IIFTYPE (NFT_META_IFTYPE == 8) big-endian u32
        for (std::size_t pos=0;pos<enc_full->bytes.size();) {
            auto msg=std::span(enc_full->bytes).subspan(pos);
            auto size=read<std::uint32_t>(msg,0);
            auto type=read<std::uint16_t>(msg,4);
            auto body=msg.first(size);
            if (type==0xa06 && has_bytes(body,"tproxy_prerouting")) {
                bool is_tp=has_bytes(body,std::string_view("tproxy\0",7));
                bool is_lo=std::ranges::search(body,lo_name).begin()!=body.end();
                if (is_tp && is_lo && tp_lo_divert==999) tp_lo_divert=tp_idx;
                if (!is_tp && is_lo && tp_lo_bypass==999) tp_lo_bypass=tp_idx;
                if (std::ranges::search(body,inc_mac[0]).begin()!=body.end() &&
                    std::ranges::search(body,iiftype_attr).begin()!=body.end()) saw_iiftype_guard=true;
                ++tp_idx;
            }
            pos+=size;
        }
        check(tp_lo_divert<tp_lo_bypass,"tproxy_prerouting marked-lo tproxy precedes iifname==lo bypass");
        check(saw_iiftype_guard,"include_macs rule includes meta iiftype ether guard");
        auto enc_repl=nft::encode("nexus_auto_redirect_w30d",&full_rd,129,true);
        check(enc_repl.has_value(),"encode atomic replace nftables");
        auto repl_cmds=commands(*enc_repl);
        check(repl_cmds.size()>3 && repl_cmds[1]==0xa02 && repl_cmds[2]==0xa00,
            "atomic replace emits DELTABLE then NEWTABLE in one batch");
        // Dual-stack route-address includes are family-scoped (IPv4-only includes must not bypass IPv6, and vice versa).
        auto count_output_rules=[&](nft::Transaction const& tx) {
            std::size_t n=0;
            for (std::size_t pos=0;pos<tx.bytes.size();) {
                auto msg=std::span(tx.bytes).subspan(pos);
                auto size=read<std::uint32_t>(msg,0);
                auto type=read<std::uint16_t>(msg,4);
                auto body=msg.first(size);
                if (type==0xa06 && has_bytes(body,std::string_view("output\0",7)) && !has_bytes(body,"tproxy_output")) ++n;
                pos+=size;
            }
            return n;
        };
        std::array<nft::Prefix,1> one_v4{{{4,24,{198,18,1,0}}}};
        std::array<nft::Prefix,1> one_v6{{{6,32,{0x20,0x01,0x0d,0xb8}}}};
        std::array<nft::Prefix,2> both_fam{one_v4[0],one_v6[0]};
        nft::Redirect rd_base{.port=32123,.ipv4=true,.ipv6=true,.socket_mark=42};
        nft::Redirect rd_v4_only=rd_base; rd_v4_only.includes=one_v4;
        nft::Redirect rd_v6_only=rd_base; rd_v6_only.includes=one_v6;
        nft::Redirect rd_both=rd_base; rd_both.includes=both_fam;
        auto e_base=nft::encode("nexus_auto_redirect_fam_base",&rd_base,1,false);
        auto e_v4=nft::encode("nexus_auto_redirect_fam_v4",&rd_v4_only,1,false);
        auto e_v6=nft::encode("nexus_auto_redirect_fam_v6",&rd_v6_only,1,false);
        auto e_both=nft::encode("nexus_auto_redirect_fam_both",&rd_both,1,false);
        check(e_base && e_v4 && e_v6 && e_both,"encode family-scoped includes");
        auto base_out=count_output_rules(*e_base);
        check(has_bytes(e_v4->bytes,"incl_v4") && !has_bytes(e_v4->bytes,"incl_v6") &&
            count_output_rules(*e_v4)==base_out+1,"IPv4-only includes add only incl_v4 rule without bypassing IPv6");
        check(!has_bytes(e_v6->bytes,"incl_v4") && has_bytes(e_v6->bytes,"incl_v6") &&
            count_output_rules(*e_v6)==base_out+1,"IPv6-only includes add only incl_v6 rule without bypassing IPv4");
        check(has_bytes(e_both->bytes,"incl_v4") && has_bytes(e_both->bytes,"incl_v6") &&
            count_output_rules(*e_both)==base_out+2,"dual-family includes add both incl_v4 and incl_v6 rules");
        // FakeIP IPv4 CIDR validation rejects /31 and /32 while accepting /30
        auto parse_fakeip=[](std::string_view cidr) {
            return config::parse_kdl(std::format(R"kdl(schema-version 1
role "client"
inbounds {{ inbound "s" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{ outbound "direct" type="direct"; }}
state {{ directory "/tmp/nexus-fakeip-test"; }}
dns {{
    listen host="127.0.0.1" port=1053
    servers {{ server "up" type="udp" host="127.0.0.1" port=5353; }}
    fake-ip server="up" ipv4-pool="{}"
    final "up"
}}
routing {{ final "direct"; }}
)kdl",cidr));
        };
        check(parse_fakeip("198.18.0.0/30").has_value(),"fake-ip /30 accepted");
        check(!parse_fakeip("198.18.0.0/31").has_value(),"fake-ip /31 rejected");
        check(!parse_fakeip("198.18.0.0/32").has_value(),"fake-ip /32 rejected");
        // OpenConnect strict DTLS (dtls #true, dtls-fallback #false) allowed with detour "direct", rejected with proxy detour
        auto parse_oc_detour=[](std::string_view target) {
            std::string extra_hop = target == "hop" ? "    outbound \"hop\" type=\"socks5\" { server host=\"127.0.0.1\" port=1081; }\n" : "";
            return config::parse_kdl(std::format(R"kdl(schema-version 1
role "client"
inbounds {{ inbound "s" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "direct" type="direct"
{}}}
endpoints {{
    endpoint "oc" type="openconnect" {{
        server host="oc.test" port=443
        tls {{ server-name "oc.test"; ca-file "/tmp/ca.crt"; }}
        authentication cookie-file="/tmp/ck"
        dtls #true
        dtls-fallback #false
        detour "{}"
    }}
}}
routing {{ final "oc"; }}
)kdl",extra_hop,target));
        };
        auto oc_direct=parse_oc_detour("direct");
        check(oc_direct.has_value(),oc_direct ? "ok" : "OpenConnect strict DTLS allowed over direct detour: "+oc_direct.error());
        check(!parse_oc_detour("hop").has_value(),"OpenConnect strict DTLS rejected over proxy detour");
        // TUN KDL route-address accepts /0 (IPv4 & IPv6), while route-exclude and interface addresses still reject /0.
        auto parse_tun_field=[](std::string_view field,std::string_view cidr) {
            return config::parse_kdl(std::format(R"kdl(schema-version 1
role "client"
inbounds {{
    inbound "t" type="tun" {{
        inet4-address "172.19.0.1/30"
        inet6-address "fdfe:dcba:9876::1/126"
        auto-route #true
        strict-route #true
        {} "{}"
    }}
}}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)kdl",field,cidr));
        };
        check(parse_tun_field("route-address","0.0.0.0/0").has_value(),"KDL TUN route-address 0.0.0.0/0 accepted");
        check(parse_tun_field("route-address","::/0").has_value(),"KDL TUN route-address ::/0 accepted");
        check(!parse_tun_field("route-exclude","0.0.0.0/0").has_value(),"KDL TUN route-exclude 0.0.0.0/0 rejected");
        check(!parse_tun_field("route-exclude","::/0").has_value(),"KDL TUN route-exclude ::/0 rejected");
        check(!config::parse_kdl(R"kdl(schema-version 1
role "client"
inbounds { inbound "t" type="tun" { inet4-address "0.0.0.0/0"; }; }
outbounds { outbound "direct" type="direct"; }
routing { final "direct"; }
)kdl").has_value(),"KDL TUN inet4-address /0 rejected");
#if defined(__linux__)
        namespace pd = packet::tun_policy_detail;
        packet::tun_network_detail::GatewayRouteRecord original{};
        original.destination.family = 4; original.index = 7;
        auto replacement = original; replacement.priority = 20300;
        pd::DefaultRoutePath path;
        check(!path.observe(original, true), "new default is drift");
        path.remember(original);
        check(path.observe(original, true) && !path.observe(original, false), "duplicate cannot hide a deletion");
        check(path.observe(replacement, true) && path.observe(replacement, false), "cancelled metric replacement");
        check(path.observe(replacement, true) && path.observe(original, false), "metric changed from zero");
        check(path.observe(original, true) && path.observe(replacement, false), "metric restored to zero");
        auto changed = replacement;
        changed.gateway.emplace()[0] = 192;
        check(!path.observe(changed, true) && !path.observe(original, false), "gateway or route loss is drift");
        changed = replacement;
        changed.source.emplace()[0] = 192;
        check(!path.observe(changed,true), "metric cannot hide a preferred source change");
        pd::DefaultRoutePath inactive;
        check(pd::observe_main(inactive,original,true,true,8) && pd::observe_main(inactive,original,false,true,8),
            "blocked family main table is not copied");
        check(!pd::observe_main(inactive,original,true,false,8) && !pd::observe_main(inactive,original,false,true,7),
            "missing family guard or changed TUN interface still fails");
        pd::SmallList<pd::Entry<decltype(original)>,1> mirrored;
        changed.table = 60001;
        mirrored.push_back({changed});
        auto local = original;
        local.destination = {4,*changed.source,32};
        check(!pd::observe_local(local,false,8,true,60001,mirrored), "FIB cannot protect a removed preferred source");
        local.destination.bytes[3]++;
        check(pd::observe_local(local,false,8,true,60001,mirrored), "unrelated local address follows FIB");
        path.remember(replacement);
        check(!path.observe(replacement, true), "metric can affect competing defaults");
        pd::SmallList<int, 4> sl;
        for (int i = 0; i < 4; ++i) sl.push_back(i);
        sl.erase_if([](int v) { return v == 1; }); // inline head compaction
        std::vector<int> seen;
        sl.for_each([&](int v) { seen.push_back(v); });
        check((seen == std::vector<int>{0, 2, 3}), "SmallList inline compaction");
        for (int i = 10; i < 30; ++i) sl.push_back(i); // force tail growth & reallocation
        sl.erase_if([](int v) { return v % 2 == 0; });
        seen.clear();
        sl.for_each([&](int v) { seen.push_back(v); });
        check(seen.size() == 11 && seen.front() == 3 && seen.back() == 29, "SmallList tail growth & compaction");
        std::size_t const pre_append = sl.size();
        int const tail0 = sl[1];
        sl.push_back(99);
        check(sl.size() == pre_append + 1 && sl[1] == tail0 && sl[pre_append] == 99, "SmallList append after compaction preserves tail indices");
        std::vector<packet::TunAddress> excs;
        excs.push_back({4, {10, 0, 0, 0}, 8});
        excs.push_back({4, {10, 1, 0, 0}, 16}); // redundant child pruned by PrefixIndex
        for (std::uint32_t i = 0; i < 1024; ++i)
            excs.push_back({4, {192, static_cast<std::uint8_t>((i >> 8) + 1), static_cast<std::uint8_t>(i & 0xff), 0}, 24});
        pd::PrefixIndex pidx(excs);
        check(pidx.covers({4, {10, 42, 7, 0}, 24}), "PrefixIndex covers nested v4");
        check(pidx.covers({4, {192, 4, 255, 0}, 24}), "PrefixIndex covers exact v4");
        check(!pidx.covers({4, {10, 0, 0, 0}, 7}), "PrefixIndex rejects broader v4");
        check(!pidx.covers({4, {198, 51, 100, 0}, 24}), "PrefixIndex rejects unrelated v4");
#endif
    }
}
int main() {
    wire();
    configuration();
    std::cout << "PASS nftables install and atomic remove encoding, auto-redirect configuration constraints\n";
}
