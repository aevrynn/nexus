#include <unistd.h>
#include <zlib.h>

import std;
import config;
import cli.proxy_dns_reload;
import cli.dns_transports;
import cli.route_files;
import policy.route_files_nxmm;
import rules;
import rules.rule_input;
import state;
import state.ruleset_storage;

auto nexus_state(int argc, char** argv) -> int;
auto nexus_rule_fetch(int argc, char** argv) -> int;

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) { ++g_failures; std::cerr << "FAIL: " << msg << '\n'; }
    }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view stem) {
            auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            path = std::filesystem::temp_directory_path() / std::format("{}-{}-{}", stem, ::getpid(), stamp);
            std::filesystem::remove_all(path);
            std::filesystem::create_directories(path);
        }
        ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
    };

    auto write_file(std::filesystem::path const& p, std::string_view data) -> void {
        std::filesystem::create_directories(p.parent_path());
        std::ofstream f(p, std::ios::out | std::ios::binary | std::ios::trunc);
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
    }

    auto sha256_hex(std::string_view data) -> std::string {
        auto digest = state::rule_sha256(data);
        check(bool(digest), "compute sha256");
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        if (digest) for (auto b : *digest) {
            auto v = std::to_integer<unsigned>(b);
            out.push_back(kHex[v >> 4]); out.push_back(kHex[v & 0x0fu]);
        }
        return out;
    }

    auto push_varint(std::vector<std::uint8_t>& out, std::uint64_t v) -> void {
        while (v >= 0x80u) { out.push_back(static_cast<std::uint8_t>((v & 0x7fu) | 0x80u)); v >>= 7; }
        out.push_back(static_cast<std::uint8_t>(v));
    }
    auto push_u64_be(std::vector<std::uint8_t>& out, std::uint64_t v) -> void {
        for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>((v >> shift) & 0xffu));
    }
    auto make_srs_with_domains(std::string_view tag, unsigned count) -> std::string {
        std::vector<std::string> keys;
        keys.reserve(count);
        for (unsigned i = 0; i < count; ++i) keys.push_back(std::format("\ndom-{}-{}.r6cache.test", tag, i));
        for (auto& k : keys) std::ranges::reverse(k);
        std::ranges::sort(keys);
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
        struct Node { std::vector<std::pair<std::uint8_t, std::size_t>> edges; bool leaf = false; };
        std::vector<Node> trie(1);
        for (auto const& key : keys) {
            std::size_t cur = 0;
            for (unsigned char c : key) {
                auto it = std::ranges::find(trie[cur].edges, c, &std::pair<std::uint8_t, std::size_t>::first);
                if (it == trie[cur].edges.end()) {
                    std::size_t nxt = trie.size(); trie.emplace_back();
                    trie[cur].edges.emplace_back(c, nxt); cur = nxt;
                } else cur = it->second;
            }
            trie[cur].leaf = true;
        }
        std::vector<std::size_t> order{0};
        std::vector<std::uint8_t> labels;
        std::vector<bool> bitmap_bits, leaf_bits;
        for (std::size_t qi = 0; qi < order.size(); ++qi) {
            auto const& node = trie[order[qi]];
            leaf_bits.push_back(node.leaf);
            for (auto [lbl, child] : node.edges) { labels.push_back(lbl); bitmap_bits.push_back(false); order.push_back(child); }
            bitmap_bits.push_back(true);
        }
        auto pack = [](std::vector<bool> const& bits) {
            std::vector<std::uint64_t> words((bits.size() + 63) / 64, 0);
            for (std::size_t i = 0; i < bits.size(); ++i) if (bits[i]) words[i / 64] |= (std::uint64_t{1} << (i % 64));
            return words;
        };
        std::vector<std::uint8_t> payload;
        push_varint(payload, 1);
        payload.push_back(0); payload.push_back(2); payload.push_back(0);
        auto lw = pack(leaf_bits), bw = pack(bitmap_bits);
        push_varint(payload, lw.size()); for (auto w : lw) push_u64_be(payload, w);
        push_varint(payload, bw.size()); for (auto w : bw) push_u64_be(payload, w);
        push_varint(payload, labels.size()); payload.insert(payload.end(), labels.begin(), labels.end());
        payload.push_back(255); payload.push_back(0);

        uLongf bound = compressBound(static_cast<uLong>(payload.size()));
        std::string out(4 + bound, '\0');
        out[0] = 'S'; out[1] = 'R'; out[2] = 'S'; out[3] = 3;
        uLongf out_len = bound;
        check(compress2(reinterpret_cast<Bytef*>(out.data() + 4), &out_len,
            reinterpret_cast<Bytef const*>(payload.data()), static_cast<uLong>(payload.size()), Z_BEST_COMPRESSION) == Z_OK,
            "zlib compress2 SRS");
        out.resize(4 + out_len);
        return out;
    }

#include "support/remote_ruleset_validation.hpp"

    auto count_nxmm_files(std::filesystem::path const& dir, std::uint64_t& total_bytes) -> std::size_t {
        total_bytes = 0; std::size_t count = 0; std::error_code ec;
        if (!std::filesystem::is_directory(dir, ec)) return 0;
        for (auto const& ent : std::filesystem::directory_iterator(dir, ec))
            if (ent.is_regular_file(ec) && ent.path().filename().string().ends_with(".nxmm")) { ++count; total_bytes += ent.file_size(ec); }
        return count;
    }

    auto test_r6_p2_4_nxmm_budget_and_clear(TempDir const& tmp) -> void {
        auto cache_dir = tmp.path / "cache", nxmm_dir = cache_dir / "nxmm";
        auto srs1 = make_srs_with_domains("one", 150), srs2 = make_srs_with_domains("two", 150);
        auto srs3 = make_srs_with_domains("thr", 150), srs4 = make_srs_with_domains("fou", 150);
        auto p1 = tmp.path / "r1.srs", p2 = tmp.path / "r2.srs", p3 = tmp.path / "r3.srs", p4 = tmp.path / "r4.srs";
        write_file(p1, srs1); write_file(p2, srs2); write_file(p3, srs3); write_file(p4, srs4);
        check(bool(route_config::nxmm_detail::try_mmap_srs_sidecar(cache_dir, srs1, false)), "R6 P2-4 initial srs1 sidecar");
        auto s1 = route_config::nxmm_detail::sidecar_path(cache_dir, srs1, false), s2 = route_config::nxmm_detail::sidecar_path(cache_dir, srs2, false);
        auto s3 = route_config::nxmm_detail::sidecar_path(cache_dir, srs3, false), s4 = route_config::nxmm_detail::sidecar_path(cache_dir, srs4, false);
        std::uint64_t budget = std::max<std::uint64_t>(4096, std::filesystem::file_size(s1) * 2 + 128);
        auto make_cfg = [&](std::filesystem::path const& srs_file) {
            return std::format("state {{ cache-directory \"{}\"; ruleset-cache-max-bytes {}; }}\n"
                "inbounds {{ inbound \"s\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\noutbounds {{ direct; }}\n"
                "routing {{ rulesets {{ geo path=\"{}\" format=\"srs\"; }}\n rules sniff-timeout-ms=300 unknown=\"skip\" {{ - rule-set=\"geo\" to=\"direct\"; }}\n final \"direct\"\n}}\n",
                cache_dir.string(), budget, srs_file.string());
        };
        auto load_srs = [&](std::filesystem::path const& srs_file) {
            auto cfg = config::parse_kdl(make_cfg(srs_file));
            check(bool(cfg), cfg ? "cfg ok" : cfg.error());
            if (!cfg) return;
            auto files = route_config::load_route_files(*cfg, (tmp.path / "cfg.kdl").string());
            check(bool(files) && files->ordered.size() == 1 && files->ordered[0].mmap != nullptr, "R6 P2-4 mmap ok");
        };
        auto now = std::filesystem::file_time_type::clock::now();
        std::filesystem::last_write_time(s1, now - std::chrono::seconds(30)); load_srs(p2);
        std::filesystem::last_write_time(s2, now - std::chrono::seconds(20)); load_srs(p3);
        std::uint64_t bytes = 0; auto cnt = count_nxmm_files(nxmm_dir, bytes);
        check(!std::filesystem::exists(s1) && std::filesystem::exists(s2) && std::filesystem::exists(s3), "R6 P2-4 oldest sidecar s1 evicted");
        check(cnt == 2 && bytes <= budget, "R6 P2-4 cache/nxmm within ruleset-cache-max-bytes");
        std::filesystem::last_write_time(s3, now - std::chrono::seconds(10)); load_srs(p2); load_srs(p4);
        cnt = count_nxmm_files(nxmm_dir, bytes);
        check(!std::filesystem::exists(s3) && std::filesystem::exists(s2) && std::filesystem::exists(s4), "R6 P2-4 stale s3 evicted on s4 write");
        check(cnt == 2 && bytes <= budget, "R6 P2-4 cache/nxmm bounded after LRU refresh");
        write_file(nxmm_dir / "orphan.nxmm.tmp.123", "tmp"); write_file(cache_dir / "selectors.state", "keep");
        check(state::RulesetCache(cache_dir, {budget}).clear().has_value(), "R6 P2-4 RulesetCache::clear() ok");
        check(count_nxmm_files(nxmm_dir, bytes) == 0 && !std::filesystem::exists(nxmm_dir / "orphan.nxmm.tmp.123"), "R6 P2-4 clear removes .nxmm");
        check(std::filesystem::exists(cache_dir / "selectors.state"), "R6 P2-4 clear preserves authority files");
        load_srs(p1); check(count_nxmm_files(nxmm_dir, bytes) == 1, "R6 P2-4 repopulated cache/nxmm");
        auto cfg_file = tmp.path / "state_clear.kdl"; write_file(cfg_file, make_cfg(p1));
        std::string a0 = "state", a1 = "clear-cache", a2 = "--config", a3 = cfg_file.string(), a4 = "--rulesets";
        char* argv_state[] = {a0.data(), a1.data(), a2.data(), a3.data(), a4.data()};
        check(nexus_state(5, argv_state) == 0 && count_nxmm_files(nxmm_dir, bytes) == 0, "R6 P2-4 nxd state clear-cache clears cache/nxmm");
        load_srs(p2); check(count_nxmm_files(nxmm_dir, bytes) == 1, "R6 P2-4 repopulated cache/nxmm for fetch clear");
        std::string f0 = "fetch", f1 = "--clear-cache", f2 = cache_dir.string();
        char* argv_fetch[] = {f0.data(), f1.data(), f2.data()};
        check(nexus_rule_fetch(3, argv_fetch) == 0 && count_nxmm_files(nxmm_dir, bytes) == 0, "R6 P2-4 nxd rule fetch --clear-cache clears cache/nxmm");
    }

    auto test_r3_b1_l1_external_fallback_delay(TempDir const& tmp) -> void {
        auto dir = tmp.path / "l1", srs_cache = dir / "cache";
        auto kdl_udp = dir / "udp.kdl", json_quic = dir / "quic.json", kdl_ok = dir / "ok.kdl";
        auto nx_udp = dir / "udp.nxmm", nx_and = dir / "and_udp.nxmm", nx_tcp = dir / "tcp.nxmm";
        auto nx_mixed = dir / "mixed.nxmm", nx_port = dir / "port.nxmm", srs_udp = dir / "udp.srs";
        write_file(kdl_udp, "rule type=\"network\" value=\"udp\"\n");
        write_file(json_quic, R"({"version": 2, "rules": [{"protocol": ["quic"]}]})");
        write_file(kdl_ok, "rule type=\"domain\" value=\"ok.test\"\n");
        auto write_nx = [&](std::filesystem::path const& p, rules::RuleSet const& rs) {
            auto bin = rules::compile_nxmm(rs);
            check(bool(bin), "R3B1-L1 compile_nxmm");
            if (bin) write_file(p, *bin);
        };
        write_nx(nx_udp, {.rules = {{"network", "udp", {}}}});
        write_nx(nx_and, {.rules = {{"and", "", {{"network", "udp", {}}, {"domain", "x.test", {}}}}}});
        write_nx(nx_tcp, {.rules = {{"network", "tcp", {}}}});
        write_nx(nx_mixed, {.rules = {{"network", "udp", {}}, {"domain", "ok.test", {}}}});
        write_nx(nx_port, {.rules = {{"port", "443", {}}}});
        std::array<std::uint8_t, 10> const raw_srs{1, 0, 1, 1, 3, 'u', 'd', 'p', 255, 0};
        uLongf bound = compressBound(raw_srs.size());
        std::string srs_bin(4 + bound, '\0');
        srs_bin[0] = 'S'; srs_bin[1] = 'R'; srs_bin[2] = 'S'; srs_bin[3] = 3;
        check(compress2(reinterpret_cast<Bytef*>(srs_bin.data() + 4), &bound, raw_srs.data(), raw_srs.size(), Z_BEST_COMPRESSION) == Z_OK, "R3B1-L1 compress SRS");
        srs_bin.resize(4 + bound);
        write_file(srs_udp, srs_bin);

        auto run_case = [&](std::filesystem::path const& path, std::string_view fmt, std::string_view rule, bool use_cache) {
            std::string st = use_cache ? std::format("state {{ cache-directory \"{}\"; }}\n", srs_cache.string()) : "";
            auto kdl = std::format("{}inbounds {{ inbound \"s\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
                "outbounds {{ direct; }}\nrouting {{ rulesets {{ rs path=\"{}\" format=\"{}\"; }}\n rules {{ {} }}\n final \"direct\"\n}}\n",
                st, path.string(), fmt, rule);
            auto cfg = config::parse_kdl(kdl);
            check(bool(cfg), cfg ? "cfg ok" : "R3B1-L1 parse failed: " + cfg.error());
            return cfg ? route_config::load_route_files(*cfg, (dir / "cfg.kdl").string()) : std::expected<route_config::RouteFiles, std::string>(std::unexpected(cfg.error()));
        };
        auto expect_reject = [&](std::expected<route_config::RouteFiles, std::string> const& r, std::string_view label) {
            check(!r && r.error().contains("fallback-delay"), std::string("R3B1-L1 reject ") + std::string(label) + (r ? " (unexpectedly loaded)" : " -> " + r.error()));
        };
        expect_reject(run_case(kdl_udp, "kdl", "- route-options fallback-delay=\"50ms\" rule-set=\"rs\"", false), "KDL udp");
        expect_reject(run_case(json_quic, "json", "- route-options fallback-delay=\"50ms\" { and { rule-set \"rs\"; port 443; }; }", false), "JSON quic and");
        expect_reject(run_case(nx_udp, "nxmm", "- route-options fallback-delay=\"50ms\" rule-set=\"rs\"", false), "NXMM udp direct");
        expect_reject(run_case(nx_udp, "nxmm", "- route-options fallback-delay=\"50ms\" { rule-set \"rs\"; }", false), "NXMM udp predicate");
        expect_reject(run_case(nx_and, "nxmm", "- route-options fallback-delay=\"50ms\" rule-set=\"rs\"", false), "NXMM and(udp,domain)");
        expect_reject(run_case(nx_tcp, "nxmm", "- route-options fallback-delay=\"50ms\" { not { rule-set \"rs\"; }; }", false), "NXMM not(tcp)");
        expect_reject(run_case(srs_udp, "srs", "- route-options fallback-delay=\"50ms\" rule-set=\"rs\"", false), "SRS udp uncached");
        expect_reject(run_case(srs_udp, "srs", "- route-options fallback-delay=\"50ms\" rule-set=\"rs\"", true), "SRS udp mmap sidecar");

        struct OkCase { std::filesystem::path p; std::string_view fmt, lbl; };
        for (auto const& [p, fmt, lbl] : {OkCase{kdl_ok, "kdl", "KDL domain"}, OkCase{nx_mixed, "nxmm", "NXMM or(udp,domain)"},
                                          OkCase{nx_port, "nxmm", "NXMM tail port"}}) {
            auto ok = run_case(p, fmt, "- route-options fallback-delay=\"50ms\" rule-set=\"rs\"", false);
            check(bool(ok), ok ? "ok" : std::string("R3B1-L1 accept ") + std::string(lbl) + ": " + ok.error());
        }
    }
}

auto main() -> int {
    TempDir tmp("nexus-r6-cache");
    test_r6_p1_2_remote_ruleset_sha256();
    test_shared_remote_nxmm();
    test_r6_p2_4_nxmm_budget_and_clear(tmp);
    test_r3_b1_l1_external_fallback_delay(tmp);
    if (g_failures != 0) { std::cerr << g_failures << " failure(s)\n"; return 1; }
    std::println("PASS ruleset_cache_audit_unit");
    return 0;
}
