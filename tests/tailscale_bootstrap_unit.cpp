import std;
import capy;
import corosio;
import crypto;
import tailscale.box;
import tailscale.control;
import tailscale.control_key_fetch;
import tailscale.control_messages;
import tailscale.derp;
import tailscale.derp_handshake;
import tailscale.derp_messages;
import tailscale.derp_selector;
import tailscale.map_session;
import tailscale.snapshot;

namespace {
    namespace ckf = tailscale::control_key_fetch;
    namespace cm = tailscale::control_messages;
    namespace ds = tailscale::derp_selector;
    namespace ms = tailscale::map_session;
    namespace noise = tailscale::control;
    using Clock = std::chrono::steady_clock;

    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    auto to_bytes(std::string_view s) -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto hex_of(std::span<std::uint8_t const, 32> key) -> std::string {
        constexpr std::string_view kHex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (auto b : key) { out.push_back(kHex[b >> 4]); out.push_back(kHex[b & 0x0f]); }
        return out;
    }

    auto frame_map(std::string_view json) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(4 + json.size());
        auto n = static_cast<std::uint32_t>(json.size());
        out[0] = static_cast<std::uint8_t>(n);
        out[1] = static_cast<std::uint8_t>(n >> 8);
        out[2] = static_cast<std::uint8_t>(n >> 16);
        out[3] = static_cast<std::uint8_t>(n >> 24);
        std::ranges::copy(json, out.begin() + 4);
        return out;
    }

    struct MockAsyncStream {
        std::string sent;
        std::string response;
        std::size_t pos = 0;
        std::size_t step = 7;
        bool fail_send = false;
        bool fail_read = false;

        auto send(std::span<std::uint8_t const> bytes, Clock::time_point) -> capy::task<bool> {
            if (fail_send) co_return false;
            sent.append(reinterpret_cast<char const*>(bytes.data()), bytes.size());
            co_return true;
        }

        auto read(std::span<std::uint8_t> out, Clock::time_point) -> capy::task<std::optional<std::size_t>> {
            if (fail_read) co_return std::nullopt;
            if (pos >= response.size()) co_return std::size_t{0};
            auto n = std::min({out.size(), step, response.size() - pos});
            std::memcpy(out.data(), response.data() + pos, n);
            pos += n;
            co_return n;
        }
    };

    auto test_control_url_parsing() -> void {
        require(ckf::default_control_url == "https://controlplane.tailscale.com", "default control URL constant");
        require(ckf::normalize_control_url("") == ckf::default_control_url, "empty URL normalizes to default");

        auto def = ckf::parse_control_url("");
        require(def && def->use_tls && !def->is_ip && def->host == "controlplane.tailscale.com" &&
                def->port == 443 && def->authority == "controlplane.tailscale.com" && def->base_path.empty() &&
                def->key_path() == "/key?v=148" && def->ts2021_path() == "/ts2021", "default URL parse");

        auto hs = ckf::parse_control_url("HTTPS://HeadScale.Example.COM:8443/ts/control/");
        require(hs && hs->use_tls && !hs->is_ip && hs->host == "headscale.example.com" && hs->port == 8443 &&
                hs->authority == "headscale.example.com:8443" && hs->base_path == "/ts/control" &&
                hs->key_path(130) == "/ts/control/key?v=130" && hs->ts2021_path() == "/ts/control/ts2021",
                "Headscale URL with port and base path");

        auto v4 = ckf::parse_control_url("https://198.51.100.10/");
        require(v4 && v4->is_ip && v4->host == "198.51.100.10" && v4->port == 443 &&
                v4->authority == "198.51.100.10" && v4->base_path.empty(), "IPv4 control URL");

        auto v6 = ckf::parse_control_url("https://[2001:db8::1]:8443/prefix/");
        require(v6 && v6->is_ip && v6->host == "2001:db8::1" && v6->port == 8443 &&
                v6->authority == "[2001:db8::1]:8443" && v6->base_path == "/prefix", "IPv6 control URL");

        auto http_denied = ckf::parse_control_url("http://headscale.local:8080");
        require(!http_denied && http_denied.error().error == ckf::Error::insecure_scheme, "reject plain http by default");
        auto http_ok = ckf::parse_control_url("http://headscale.local", true);
        require(http_ok && !http_ok->use_tls && http_ok->port == 80 && http_ok->authority == "headscale.local",
                "opt-in insecure http for local Headscale");

        for (auto bad : {"ftp://example.com", "https://user@example.com", "https://example.com?x=1",
                         "https://example.com#frag", "https://example.com:0", "https://example.com:70000",
                         "https://example.com/a/../b", "https://bad host.com", "https://bad\r\nhost",
                         "https://[fe80::1%25eth0]", "https://-bad.example.com", "https://"}) {
            require(!ckf::parse_control_url(bad, true).has_value(), std::string("reject malformed URL: ") + bad);
        }

        auto req = ckf::encode_key_request(*hs, 148);
        require(req && req->starts_with("GET /ts/control/key?v=148 HTTP/1.1\r\n") &&
                req->contains("Host: headscale.example.com:8443\r\n") &&
                req->contains("Accept: application/json\r\n") &&
                req->ends_with("\r\n\r\n"), "encoded HTTP/1.1 key request");
        require(!ckf::encode_key_request(*hs, 0).has_value(), "reject capability version 0");
    }

    auto test_control_key_json_and_http() -> void {
        std::string pub_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::string leg_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        std::string zero_hex(64, '0');

        // 1. Modern Tailscale response: non-zero publicKey + all-zero legacyPublicKey.
        auto ts_json = std::format(R"({{"publicKey":"mkey:{}","legacyPublicKey":"mkey:{}"}})", pub_hex, zero_hex);
        auto ts_keys = ckf::parse_key_response_json(ts_json);
        require(ts_keys && ckf::format_machine_public_key(ts_keys->public_key) == "mkey:" + pub_hex &&
                !ts_keys->legacy_public_key.has_value(), "modern Tailscale response with zero legacy key");

        // 2. Headscale response with both non-zero keys + uppercase hex + extra metadata.
        std::string upper_pub = pub_hex;
        for (char& c : upper_pub) if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        auto hs_json = std::format(
            R"({{"publicKey":"mkey:{}","legacyPublicKey":"mkey:{}","server":"headscale"}})", upper_pub, leg_hex);
        auto hs_keys = ckf::parse_key_response_json(hs_json);
        require(hs_keys && hs_keys->legacy_public_key.has_value() &&
                ckf::format_machine_public_key(hs_keys->public_key) == "mkey:" + pub_hex &&
                ckf::format_machine_public_key(*hs_keys->legacy_public_key) == "mkey:" + leg_hex,
                "Headscale response with both keys");

        // 3. Headscale response omitting legacyPublicKey or setting it to null/empty.
        for (auto body : {std::format(R"({{"publicKey":"mkey:{}"}})", pub_hex),
                          std::format(R"({{"publicKey":"mkey:{}","legacyPublicKey":null}})", pub_hex),
                          std::format(R"({{"publicKey":"mkey:{}","legacyPublicKey":""}})", pub_hex)}) {
            auto k = ckf::parse_key_response_json(body);
            require(k && !k->legacy_public_key.has_value(), "omitted/null/empty legacyPublicKey accepted");
        }

        // 4. Reject zero publicKey, missing publicKey, wrong prefix, bad length, non-hex, duplicate keys, oversized.
        auto z_res = ckf::parse_key_response_json(std::format(R"({{"publicKey":"mkey:{}"}})", zero_hex));
        require(!z_res && z_res.error().error == ckf::Error::zero_key, "reject all-zero publicKey");

        auto dup = ckf::parse_key_response_json(std::format(
            R"({{"publicKey":"mkey:{}","publicKey":"mkey:{}"}})", pub_hex, leg_hex));
        require(!dup && dup.error().error == ckf::Error::duplicate, "reject duplicate publicKey");

        for (auto bad : {
                std::string{}, std::string("[]"), std::string("null"), std::string("{}"),
                std::format(R"({{"publicKey":"nodekey:{}"}})", pub_hex),
                std::format(R"({{"publicKey":"mkey:{}"}})", pub_hex.substr(0, 63)),
                std::format(R"({{"publicKey":"mkey:{}a"}})", pub_hex),
                std::format(R"({{"publicKey":"mkey:g{}"}})", pub_hex.substr(1)),
                std::format(R"({{"publicKey":"mkey:{}","legacyPublicKey":"mkey:short"}})", pub_hex),
                std::format(R"({{"publicKey":"mkey:{}","legacyPublicKey":123}})", pub_hex),
                std::format(R"({{"publicKey":"mkey:{}"}}trailing)", pub_hex)}) {
            require(!ckf::parse_key_response_json(bad).has_value(), "reject invalid key JSON: " + bad);
        }

        // Exact 64 KiB boundary vs 64 KiB + 1 rejection.
        std::string exact = std::format(R"({{"publicKey":"mkey:{}"}})", pub_hex);
        exact.append(ckf::max_key_response_bytes - exact.size(), ' ');
        require(ckf::parse_key_response_json(exact).has_value(), "accept exact 64KiB JSON");
        exact.push_back(' ');
        auto over = ckf::parse_key_response_json(exact);
        require(!over && over.error().error == ckf::Error::size, "reject >64KiB JSON");

        // 5. HTTP/1.1 wire decoding: byte-by-byte Content-Length, chunked, close-delimited, errors.
        std::string fixed_wire = std::format(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            ts_json.size(), ts_json);
        {
            ckf::KeyHttpResponseDecoder dec;
            for (char c : fixed_wire) {
                auto b = static_cast<std::uint8_t>(c);
                auto step = dec.feed(std::span(&b, 1));
                require(step.has_value(), "byte-by-byte fixed feed");
            }
            require(dec.complete() && dec.status() == 200, "fixed response complete");
            auto parsed = dec.finish();
            require(parsed && *parsed == *ts_keys, "fixed HTTP key decode match");
        }

        auto p1 = hs_json.substr(0, 31), p2 = hs_json.substr(31);
        std::string chunked_wire = std::format(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            p1.size(), p1, p2.size(), p2);
        auto chunked_parsed = ckf::parse_http_key_response(to_bytes(chunked_wire));
        require(chunked_parsed && *chunked_parsed == *hs_keys, "chunked HTTP key decode");

        std::string close_wire = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + ts_json;
        auto close_parsed = ckf::parse_http_key_response(to_bytes(close_wire));
        require(close_parsed && *close_parsed == *ts_keys, "close-delimited HTTP key decode");

        std::string status404 = "HTTP/1.1 404 Not Found\r\nContent-Length: 90000\r\n\r\nnot found";
        auto err404 = ckf::parse_http_key_response(to_bytes(status404));
        require(!err404 && err404.error() == ckf::Failure{ckf::Error::http_status, 404}, "404 fails with http_status");

        std::string cl_over = "HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n{}";
        auto err_cl = ckf::parse_http_key_response(to_bytes(cl_over));
        require(!err_cl && err_cl.error().error == ckf::Error::size, "reject oversized Content-Length");

        std::string chunk_over = std::format("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n{}\r\n0\r\n\r\n",
                                             std::string(65537, 'x'));
        auto err_chunk = ckf::parse_http_key_response(to_bytes(chunk_over));
        require(!err_chunk && err_chunk.error().error == ckf::Error::size, "reject oversized chunked response");

        std::string trunc = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}";
        auto err_tr = ckf::parse_http_key_response(to_bytes(trunc));
        require(!err_tr && err_tr.error().error == ckf::Error::truncated, "reject truncated body");

        std::string conflict = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}";
        require(!ckf::parse_http_key_response(to_bytes(conflict)).has_value(), "reject CL+TE smuggling");

        std::string gzip_wire = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}";
        require(!ckf::parse_http_key_response(to_bytes(gzip_wire)).has_value(), "reject non-identity encoding");

        // 6. Async stream coroutine fetch test.
        corosio::io_context ioc;
        auto target = *ckf::parse_control_url("https://hs.example.com:8443/ts/");
        MockAsyncStream stream{.response = chunked_wire, .step = 9};
        std::expected<ckf::ControlPublicKeys, ckf::Failure> async_res = std::unexpected(ckf::Failure{ckf::Error::transport});
        auto run = [&]() -> capy::task<void> {
            async_res = co_await ckf::fetch_control_key_on_stream(stream, target, Clock::now() + std::chrono::seconds(5), 148);
        };
        capy::run_async(ioc.get_executor())(run());
        ioc.run();
        require(async_res && *async_res == *hs_keys, "async fetch_control_key_on_stream parsed keys");
        require(stream.sent.starts_with("GET /ts/key?v=148 HTTP/1.1\r\nHost: hs.example.com:8443\r\n"),
                "async fetch sent expected GET /key request");
    }

    auto test_derp_selector_ranking_deltas_and_failover() -> void {
        auto self_priv = *crypto::X25519Private::generate();
        auto self_pub = *noise::NodePublic::from_bytes(*self_priv.public_key());
        auto t0 = Clock::time_point{std::chrono::seconds(1000)};

        std::string sha_cert(64, 'a');
        auto derp_json = std::format(R"({{
            "omitDefaultRegions": true,
            "HomeParams": {{"RegionScore": {{"1": 1.0, "2": 1.0, "3": 1.0}}}},
            "Regions": {{
                "1": {{"RegionID": 1, "RegionCode": "nyc", "RegionName": "New York", "Nodes": [
                    {{"Name": "1a", "RegionID": 1, "HostName": "derp1a.example.com", "IPv4": "198.51.100.1", "IPv6": "none", "DERPPort": 0, "STUNPort": 0}},
                    {{"Name": "1b", "RegionID": 1, "HostName": "derp1b.example.com", "IPv4": "198.51.100.2", "DERPPort": 8443, "STUNPort": 13478}}
                ]}},
                "2": {{"RegionID": 2, "RegionCode": "sfo", "RegionName": "San Francisco", "Nodes": [
                    {{"Name": "2a", "RegionID": 2, "HostName": "derp2a.example.com", "CertName": "sha256-raw:{}", "IPv4": "198.51.100.20", "DERPPort": 443, "STUNPort": -1}}
                ]}},
                "3": {{"RegionID": 3, "RegionCode": "fra", "RegionName": "Frankfurt", "Nodes": [
                    {{"Name": "3a", "RegionID": 3, "HostName": "derp3a.example.com", "IPv4": "198.51.100.30", "IPv6": "2001:db8::30", "DERPPort": 443, "STUNPort": 3478}},
                    {{"Name": "3s", "RegionID": 3, "HostName": "stun3.example.com", "IPv4": "198.51.100.31", "STUNOnly": true, "STUNPort": 3478}}
                ]}},
                "4": {{"RegionID": 4, "RegionCode": "avoided", "Avoid": true, "Nodes": [
                    {{"Name": "4a", "RegionID": 4, "HostName": "derp4a.example.com", "IPv4": "198.51.100.40"}}
                ]}},
                "5": {{"RegionID": 5, "RegionCode": "testonly", "Nodes": [
                    {{"Name": "5a", "RegionID": 5, "HostName": "derp5a.example.com", "IPv4": "198.51.100.50", "InsecureForTests": true}}
                ]}}
            }}
        }})", sha_cert);

        // Feed full MapResponse with DERPMap + HomeDERP=2 into map_session::Session.
        auto map_json = std::format(
            R"({{"Node":{{"ID":1,"Name":"gw.tailnet.ts.net.","Key":"nodekey:{}","HomeDERP":2,"Addresses":["100.64.0.1/32"],"MachineAuthorized":true}},"DERPMap":{},"PacketFilter":[]}})",
            hex_of(self_pub.view()), derp_json);
        std::vector<std::uint8_t> storage(65536);
        auto candidate = std::make_unique<cm::MapCandidate>();
        auto state = std::make_unique<ms::State>();
        auto scratch = std::make_unique<tailscale::snapshot::Scratch>();
        ms::Session session({self_pub, 1, 1}, storage, *candidate, *state, *scratch);
        require(!session.feed(frame_map(map_json)).error && state->ready() && state->derp_map() != nullptr,
                "map_session parsed full DERPMap");

        ds::DerpMapSelector selector(ds::SelectorOptions{
            .home_hysteresis_ratio = 0.85,
            .failure_cooldown = std::chrono::seconds(30),
            .probe_ttl = std::chrono::seconds(120),
            .allow_insecure_for_tests = false,
        });
        require(state->sync_derp_selector(selector), "sync_derp_selector updated topology");
        require(!selector.empty() && selector.generation() == 1, "selector populated");

        // Pre-probe: prefers Self.HomeDERP (region 2) + extracts sha256-raw CertName!
        auto pre = selector.select_home(t0);
        require(pre && pre->region_id == 2 && pre->node_name == "2a" && pre->port == 443 &&
                pre->tls_cert_sha256 == sha_cert && pre->tls_server_name == "derp2a.example.com",
                "pre-probe prefers HomeDERP region 2 with sha256-raw cert pin");

        // STUN probe targets skip Avoid (4), STUNPort=-1 (2a), InsecureForTests (5a), include STUNOnly (3s).
        auto probes = selector.probe_targets();
        require(probes.size() == 4, "exact 4 STUN probe targets (1a, 1b, 3a, 3s)");
        require(probes[0].node_name == "1a" && probes[0].stun_port == 3478 &&
                probes[1].node_name == "1b" && probes[1].stun_port == 13478 &&
                probes[2].node_name == "3a" && probes[3].node_name == "3s", "STUN probe target ordering/ports");

        // Avoid region 4 is excluded from select_home, but available for select_for_region(4)!
        auto r4 = selector.select_for_region(4, t0);
        require(r4 && r4->region_id == 4 && r4->node_name == "4a", "select_for_region allows Avoid peer relay");
        require(!selector.select_for_region(5, t0).has_value(), "InsecureForTests excluded by default");

        // Probe RTTs arrive -> region 3 (12ms) beats region 2 (30ms) and region 1 (45ms).
        selector.record_probe_rtt(1, "1a", std::chrono::milliseconds(45), t0);
        selector.record_probe_rtt(2, "2a", std::chrono::milliseconds(30), t0);
        selector.record_probe_rtt(3, "3a", std::chrono::milliseconds(12), t0);
        auto best = selector.select_home(t0);
        require(best && best->region_id == 3 && best->node_name == "3a" && best->ipv6 == "2001:db8::30",
                "lowest RTT selects region 3");

        // Hysteresis: 11ms on region 1 is NOT < 12ms * 0.85 (10.2ms) -> stays on region 3!
        selector.record_probe_rtt(1, "1a", std::chrono::milliseconds(11), t0 + std::chrono::seconds(1));
        auto sticky = selector.select_home(t0 + std::chrono::seconds(1));
        require(sticky && sticky->region_id == 3, "hysteresis prevents flapping to marginally faster region");

        // 9ms on region 1 IS < 10.2ms -> migrates to region 1 (1a, ipv6_disabled=true)!
        selector.record_probe_rtt(1, "1a", std::chrono::milliseconds(9), t0 + std::chrono::seconds(2));
        auto migrated = selector.select_home(t0 + std::chrono::seconds(2));
        require(migrated && migrated->region_id == 1 && migrated->node_name == "1a" && migrated->ipv6_disabled,
                "meaningfully faster RTT migrates home to region 1");

        // Failover within region 1 (1a -> 1b), then across regions (1 -> 3), then cooldown recovery!
        auto t_fail = t0 + std::chrono::seconds(3);
        selector.record_failure(1, "1a", t_fail);
        auto fo_region = selector.select_for_region(1, t_fail);
        require(fo_region && fo_region->node_name == "1b" && fo_region->port == 8443 &&
                fo_region->authority == "derp1b.example.com:8443", "failover to healthy sibling node 1b");
        // Home selection prefers probed healthy region 3 (12ms) over unprobed 1b!
        auto fo_home = selector.select_home(t_fail);
        require(fo_home && fo_home->region_id == 3, "home fails over to next fastest healthy region 3");

        // Advance past 30s cooldown -> 1a recovers and beats region 3 again (9ms < 12ms * 0.85)!
        auto t_recover = t_fail + std::chrono::seconds(31);
        auto recovered = selector.select_home(t_recover);
        require(recovered && recovered->region_id == 1 && recovered->node_name == "1a", "cooldown recovery");

        // Hot delta update 1: HomeParams-only delta (Regions omitted!) scales region 2 by 0.2 -> 30*0.2 = 6ms wins!
        auto hp_delta = R"({"DERPMap":{"HomeParams":{"RegionScore":{"2":0.2}}}})";
        require(!session.feed(frame_map(hp_delta)).error, "feed HomeParams-only DERPMap delta");
        require(state->sync_derp_selector(selector), "sync HomeParams-only delta");
        auto scored = selector.select_home(t_recover);
        require(scored && scored->region_id == 2 && scored->node_name == "2a",
                "HomeParams RegionScore scales region 2 to win while preserving regions & RTTs");

        // Hot delta update 2: Regions delta removes region 2 and changes 1a IP -> prunes region 2 & invalidates 1a RTT!
        auto reg_delta = R"({"DERPMap":{"Regions":{
            "1":{"RegionID":1,"RegionCode":"nyc","Nodes":[{"Name":"1a","RegionID":1,"HostName":"derp1a.example.com","IPv4":"198.51.100.99"}]},
            "3":{"RegionID":3,"RegionCode":"fra","Nodes":[{"Name":"3a","RegionID":3,"HostName":"derp3a.example.com","IPv4":"198.51.100.30","IPv6":"2001:db8::30"}]}
        }}})";
        require(!session.feed(frame_map(reg_delta)).error, "feed Regions replacement delta");
        require(state->sync_derp_selector(selector), "sync Regions replacement delta");
        auto after_rm = selector.select_home(t_recover);
        require(after_rm && after_rm->region_id == 3 && after_rm->measured_rtt == std::chrono::milliseconds(12),
                "removing region 2 & changing 1a IP preserves 3a RTT and selects region 3");
        auto r1_new = selector.select_for_region(1, t_recover);
        require(r1_new && r1_new->ipv4 == "198.51.100.99" && !r1_new->measured_rtt.has_value(),
                "changed node IP invalidated stale RTT");

        // Opt-in InsecureForTests works when explicitly enabled.
        ds::DerpMapSelector insecure_sel(ds::SelectorOptions{.allow_insecure_for_tests = true});
        auto parsed_insec = insecure_sel.apply_map_json({cm::Presence::value, derp_json}, 5);
        require(parsed_insec && *parsed_insec, "apply_map_json with allow_insecure_for_tests");
        auto r5 = insecure_sel.select_for_region(5, t0);
        require(r5 && r5->region_id == 5 && r5->insecure_for_tests, "opt-in InsecureForTests target selectable");

        // Malformed DERPMap fails closed (including B-H7 invalid TLS hostnames / CertName).
        ds::DerpMap bad_map;
        for (auto bad_json : {
                R"({"Regions":{"1":{"RegionID":2,"Nodes":[]}}})",
                R"({"Regions":{"0":{"RegionID":0,"Nodes":[]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"h","STUNPort":-2}]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[]},"1":{"RegionID":1,"Nodes":[]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"bad host.example"}]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"derp.example."}]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"-bad.example"}]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"12345"}]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"derp.example","CertName":"bad cert"}]}}})",
                R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"derp.example","CertName":"sha256-raw:nothex"}]}}})"}) {
            require(!ds::apply_derp_map_delta(bad_map, {cm::Presence::value, bad_json}).has_value(),
                    std::string("reject malformed DERPMap: ") + bad_json);
        }

        // B-H7: Programmatic DerpMapSelector::apply_map also filters invalid TLS hostnames & brackets IPv6 authority.
        ds::DerpMap prog_map;
        ds::DerpRegionSpec bad_reg{10, "bad", "Bad", false, false, {
            ds::DerpNodeSpec{.name = "b1", .region_id = 10, .host_name = "bad host", .derp_port = 443, .stun_port = 3478},
            ds::DerpNodeSpec{.name = "b2", .region_id = 10, .host_name = "ok.example", .cert_name = "bad cert.", .derp_port = 443, .stun_port = -1},
        }};
        ds::DerpRegionSpec v6_reg{11, "v6", "IPv6", false, false, {
            ds::DerpNodeSpec{.name = "v6a", .region_id = 11, .host_name = "2001:db8::10", .derp_port = 8443, .stun_port = 3478},
        }};
        prog_map.regions.emplace(10, bad_reg);
        prog_map.regions.emplace(11, v6_reg);
        require(!bad_reg.can_serve_derp() && v6_reg.can_serve_derp(), "B-H7 can_serve_derp hostname validation");
        ds::DerpMapSelector prog_sel;
        prog_sel.apply_map(prog_map);
        require(!prog_sel.select_for_region(10, t0).has_value(), "B-H7 selector skips invalid host/cert nodes");
        auto v6_t = prog_sel.select_for_region(11, t0);
        require(v6_t && v6_t->authority == "[2001:db8::10]:8443" && v6_t->tls_server_name == "2001:db8::10",
                "B-H7 selector accepts IPv6 literal with bracketed authority");
        auto prog_probes = prog_sel.probe_targets();
        require(prog_probes.size() == 1 && prog_probes[0].region_id == 11, "B-H7 probe_targets filters invalid host_name");
    }

    auto test_zero_pin_derp_handshake() -> void {
        namespace derp = tailscale::derp;
        auto client_priv = *crypto::X25519Private::generate();
        auto server_priv = *crypto::X25519Private::generate();
        auto server_pub = *server_priv.public_key();
        auto now = derp::HandshakeClock::now();

        // Zero-pin dynamic handshake accepts TLS-authenticated non-zero FrameServerKey.
        derp::ClientHandshake hs(client_priv, std::nullopt, now, now + std::chrono::seconds(5));
        std::vector<std::uint8_t> sk_payload(derp::magic.size() + derp::key_size);
        std::ranges::copy(derp::magic, sk_payload.begin());
        std::ranges::copy(server_pub, sk_payload.begin() + derp::magic.size());
        derp::Nonce nonce{};
        require(crypto::random_bytes(nonce).has_value(), "derp nonce");
        auto client_info = hs.start({derp::Type::server_key, sk_payload}, nonce, now);
        require(client_info && hs.server_key() == server_pub, "zero-pin DERP handshake accepted server key");

        // Server seals ServerInfo back; client finishes handshake cleanly.
        auto shared = *tailscale::box::SharedKey::derive(server_priv, *client_priv.public_key());
        derp::Nonce srv_nonce{};
        require(crypto::random_bytes(srv_nonce).has_value(), "server nonce");
        constexpr std::string_view info_json = R"({"version":2,"TokenBucketBytesPerSecond":10000,"TokenBucketBytesBurst":20000})";
        std::vector<std::uint8_t> si_payload(derp::nonce_size + info_json.size() + tailscale::box::tag_size);
        std::ranges::copy(srv_nonce, si_payload.begin());
        auto sealed = shared.seal_to(std::span(si_payload).subspan(derp::nonce_size), srv_nonce, to_bytes(info_json));
        require(sealed.has_value(), "seal ServerInfo");
        auto settings = hs.finish({derp::Type::server_info, si_payload}, now);
        require(settings && settings->bytes_per_second == 10000 && hs.server_key() == server_pub,
                "zero-pin DERP handshake finished cleanly");

        // Zero-pin handshake STILL rejects all-zero server key!
        derp::ClientHandshake hs_zero(client_priv, std::nullopt, now, now + std::chrono::seconds(5));
        std::vector<std::uint8_t> zero_sk(derp::magic.size() + derp::key_size, 0);
        std::ranges::copy(derp::magic, zero_sk.begin());
        auto rej = hs_zero.start({derp::Type::server_key, zero_sk}, nonce, now);
        require(!rej && rej.error() == derp::HandshakeError::server_identity, "reject all-zero DERP server key");
    }
    auto test_derp_jitter_suppression() -> void {
        ds::DerpMap map{};
        map.regions[1] = ds::DerpRegionSpec{1, "r1", "R1", false, false, {{"1a", 1, "r1.example.com", "", "198.51.100.1"}}};
        map.regions[2] = ds::DerpRegionSpec{2, "r2", "R2", false, false, {{"2a", 2, "r2.example.com", "", "198.51.100.2"}}};
        ds::DerpMapSelector sel(ds::SelectorOptions{
            .home_hysteresis_ratio = 0.85,
            .home_hysteresis_min_delta = std::chrono::milliseconds(5),
            .home_min_dwell = std::chrono::seconds(15),
            .rtt_ewma_alpha = 0.5,
        });
        require(sel.apply_map(map), "jitter test map loaded");
        auto t0 = ds::Clock::now();
        sel.record_probe_rtt(1, "1a", std::chrono::milliseconds(6), t0);
        sel.record_probe_rtt(2, "2a", std::chrono::milliseconds(20), t0);
        require(sel.select_home(t0)->region_id == 1, "initial home region 1");
        sel.record_probe_rtt(2, "2a", std::chrono::milliseconds(4), t0 + std::chrono::seconds(20));
        sel.record_probe_rtt(2, "2a", std::chrono::milliseconds(4), t0 + std::chrono::seconds(21));
        sel.record_probe_rtt(2, "2a", std::chrono::milliseconds(4), t0 + std::chrono::seconds(22));
        require(sel.select_home(t0 + std::chrono::seconds(22))->region_id == 1, "min-delta blocks 6ms->4ms flapping");
        sel.record_probe_rtt(2, "2a", std::chrono::milliseconds(15), t0 + std::chrono::seconds(23));
        sel.record_probe_rtt(2, "2a", std::chrono::milliseconds(15), t0 + std::chrono::seconds(23));
        sel.record_probe_rtt(1, "1a", std::chrono::milliseconds(50), t0 + std::chrono::seconds(23));
        sel.record_probe_rtt(1, "1a", std::chrono::milliseconds(50), t0 + std::chrono::seconds(24));
        require(sel.select_home(t0 + std::chrono::seconds(24))->region_id == 2, "past dwell + >5ms switches to region 2");
        for (int i = 0; i < 6; ++i)
            sel.record_probe_rtt(1, "1a", std::chrono::milliseconds(1), t0 + std::chrono::seconds(25 + i));
        map.regions[3] = ds::DerpRegionSpec{3, "r3", "R3", false, false, {{"3a", 3, "r3.example.com"}}};
        require(sel.apply_map(map), "new region added during dwell");
        auto first = sel.probe_targets(), next = sel.probe_targets(1);
        require(first.size() == 3 && next.size() == 3 && first[0].region_id == 2 && next[0].region_id == 2 &&
                first[1].region_id == 1 && next[1].region_id == 3, "home first, rotate remaining STUN probes");
        require(sel.select_home(t0 + std::chrono::seconds(30))->region_id == 2, "dwell window suppresses rapid flip back");
        require(sel.select_home(t0 + std::chrono::seconds(40))->region_id == 1, "switches cleanly after dwell expires");
    }
}

#include "support/tailscale_derp_selection.hpp"
auto main() -> int {
    test_control_url_parsing();
    test_control_key_json_and_http();
    test_derp_selector_ranking_deltas_and_failover();
    test_derp_jitter_suppression();
    test_derp_selection_edges();
    test_zero_pin_derp_handshake();
    std::cout << "tailscale_bootstrap_unit: ALL PASSED\n";
    return 0;
}
