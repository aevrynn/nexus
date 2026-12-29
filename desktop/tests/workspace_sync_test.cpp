#ifndef _WIN32
#include <sys/stat.h>
#endif

import std;
import provider.workspace_compose;
import provider.secret_file;
import diagnostics.udp_probe;
import desktop.desktop_host_config;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.workspace_composer;
import desktop.workspace_edit;
import desktop.workspace_models;
import desktop.workspace_store;
import desktop.workspace_sync;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-ws-sync-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto test_webdav_url_validation() -> void {
        expect(desktop::validate_webdav_url("https://dav.example.net/nexus/").has_value(), "HTTPS WebDAV accepted");
        expect(desktop::validate_webdav_url("http://127.0.0.1:8080/dav/").has_value(), "loopback IPv4 HTTP accepted for tests");
        expect(desktop::validate_webdav_url("http://localhost:8080/dav/").has_value(), "localhost HTTP accepted for tests");
        expect(desktop::validate_webdav_url("http://[::1]:8080/dav/").has_value(), "loopback IPv6 HTTP accepted for tests");
        expect(desktop::validate_webdav_url("http://[0::1]:8080/dav/").has_value(), "non-canonical IPv6 loopback [0::1] accepted");
        expect(desktop::validate_webdav_url("http://[0000::0001]:8080/dav/").has_value(), "expanded IPv6 loopback [0000::0001] accepted");
        expect(desktop::validate_webdav_url("http://[::0.0.0.1]:8080/dav/").has_value(), "mixed IPv6 loopback [::0.0.0.1] accepted");
        expect(desktop::validate_webdav_url("http://[0::0.0.0.1]:8080/dav/").has_value(), "mixed IPv6 loopback [0::0.0.0.1] accepted");
        expect(desktop::validate_webdav_url("http://[0:0:0:0:0:0:0.0.0.1]:8080/dav/").has_value(), "expanded mixed IPv6 loopback accepted");
        expect(!desktop::validate_webdav_url("http://[::]:8080/dav/").has_value(), "wildcard IPv6 [::] rejected for plaintext HTTP");
        expect(!desktop::validate_webdav_url("http://[::0.0.0.0]:8080/dav/").has_value(), "mixed wildcard IPv6 [::0.0.0.0] rejected");
        expect(!desktop::validate_webdav_url("http://[::0.0.0.2]:8080/dav/").has_value(), "mixed non-loopback IPv6 [::0.0.0.2] rejected");
        expect(!desktop::validate_webdav_url("http://[::ffff:127.0.0.1]:8080/dav/").has_value(), "IPv4-mapped [::ffff:127.0.0.1] rejected");
        expect(!desktop::validate_webdav_url("http://[0:0:0:0:0:0:0:0.0.0.1]:8080/dav/").has_value(), "9-group mixed IPv6 rejected");
        expect(!desktop::validate_webdav_url("http://[0:0:0:0:0:0::0.0.0.1]:8080/dav/").has_value(), "zero-compression :: mixed IPv6 rejected");
        expect(!desktop::validate_webdav_url("http://[::01.0.0.1]:8080/dav/").has_value(), "leading-zero IPv4 octet in mixed IPv6 rejected");
        expect(!desktop::validate_webdav_url("http://[0.0.0.1::1]:8080/dav/").has_value(), "IPv4 tail before :: rejected");
        expect(!desktop::validate_webdav_url("http://dav.example.net/nexus/").has_value(), "non-loopback plaintext HTTP rejected");
        expect(!desktop::validate_webdav_url("https://user:pass@dav.example.net/").has_value(), "embedded URL credentials rejected");
        expect(!desktop::validate_webdav_url("ftp://dav.example.net/").has_value(), "non-HTTP scheme rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/\r\nX-Inject: 1").has_value(), "CRLF injection rejected");
        // P3A-M6 + R2-LOW: Explicit & percent-encoded legacy nexus-workspace-v1.enc targets rejected fail-closed.
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v1.enc").has_value(),
            "explicit nexus-workspace-v1.enc URL rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/NEXUS-WORKSPACE-V1.ENC?token=abc").has_value(),
            "explicit uppercase nexus-workspace-v1.enc with query rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-%761.enc").has_value(),
            "percent-encoded v1.enc rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v1%2eenc?tok=1").has_value(),
            "percent-encoded dot v1.enc rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus%2Fnexus-workspace-v1.enc").has_value(),
            "percent-encoded slash v1.enc rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v1.enc/").has_value(),
            "trailing-slash v1.enc rejected");
        expect(desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v2.enc?token=abc").has_value(),
            "explicit nexus-workspace-v2.enc with query accepted");
    }

    auto test_passphrase_and_webdav_isolation_from_workspace() -> void {
        auto dir = make_temp_dir("isolation");
        auto host = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        host.webdav_url = "https://dav.example.net/nexus/";
        host.webdav_username = "alice";
        host.webdav_password = "super-secret-dav-password";
        host.sync_passphrase = "ultra-secret-e2ee-passphrase";
        host.sync_device_label = "Linux-Workstation";
        host.webdav_last_etag = "\"etag-42\"";
        host.webdav_last_revision = 12;

        auto host_path = dir / "host.json";
        expect(desktop::save_desktop_host_config(host_path, host), "save host.json with WebDAV creds");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(host_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "host.json written 0600");
#endif
        std::ifstream host_in(host_path, std::ios::binary);
        std::ostringstream host_ss;
        host_ss << host_in.rdbuf();
        auto reloaded = desktop::desktop_host_from_json(host_ss.str());
        expect(reloaded && reloaded->webdav_url == host.webdav_url && reloaded->webdav_password == host.webdav_password &&
               reloaded->sync_passphrase == host.sync_passphrase && reloaded->webdav_last_etag == "\"etag-42\"" &&
               reloaded->webdav_last_revision == 12, "host.json round-trips WebDAV & sync passphrase");

        desktop::set_webdav_target(host, host.webdav_url, host.webdav_username);
        expect(host.webdav_last_revision == 12 && host.webdav_last_etag == "\"etag-42\"", "same target keeps sync state");
        desktop::set_webdav_target(host, host.webdav_url, "bob");
        expect(!host.webdav_last_revision && host.webdav_last_etag.empty(), "new WebDAV account resets sync state");
        host.webdav_last_etag = "\"etag-4\"";
        host.webdav_last_revision = 4;
        desktop::set_webdav_target(host, "https://dav.example.net/other/", "bob");
        expect(!host.webdav_last_revision && host.webdav_last_etag.empty(), "new WebDAV path resets sync state");

        auto ws = desktop::make_default_workspace();
        auto ws_json = desktop::workspace_to_json(ws);
        expect(!ws_json.contains("webdav_url") && !ws_json.contains("webdav_password") &&
               !ws_json.contains("sync_passphrase") && !ws_json.contains("super-secret-dav-password") &&
               !ws_json.contains("ultra-secret-e2ee-passphrase"),
            "workspace.json NEVER contains WebDAV credentials or E2EE sync passphrase");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_direct_workspace_operations() -> void {
        auto doc = desktop::make_default_workspace();
        desktop::OutboundItem outbound{
            .id = "edge", .tag = desktop::make_outbound_tag("edge"),
            .name = "Edge", .subscription_id = "manual", .kind = "protocol",
        };
        outbound.node = {.protocol = "trojan", .server = "edge.example", .port = 443, .password = "example-only"};
        doc.outbounds.push_back(outbound);
        doc.groups[0].selected_target = outbound.id;
        auto json = desktop::workspace_to_json(doc);
        auto shared = provider::export_workspace_share(json, {outbound.id});
        expect(shared.ok && shared.uri.starts_with("nexus://share/v1/") && shared.exported_count == 1, "export a share");
        auto imported = provider::import_workspace_share(
            desktop::workspace_to_json(desktop::make_default_workspace()), shared.uri, "manual");
        expect(imported.ok && imported.imported_ids.size() == 1, "import the share");
        auto restored = desktop::workspace_from_json(imported.workspace_json);
        expect(restored && restored->outbounds.size() == 1 && restored->outbounds.front().node.password == "example-only",
               "import preserved the outbound and credentials");
        expect(!provider::import_workspace_share(json, "nexus://share/v1/invalid").ok, "reject a malformed share");
        expect(!provider::export_workspace_share(json, {"missing"}).ok, "reject a missing share root");

        auto dir = make_temp_dir("direct-sync");
        auto sealed = provider::seal_workspace_sync(json, "synthetic-passphrase", "Desktop", dir.string());
        expect(sealed.ok && !sealed.envelope_json.contains("example-only"), "seal without a passphrase file");
        auto meta = desktop::parse_sync_envelope_meta(sealed.envelope_json);
        expect(meta.valid && meta.device_label == "Desktop", "recognize the generated envelope");
        expect(!desktop::parse_sync_envelope_meta(R"({"format":"nexus-sync-v2","ciphertext_b64":"AQID"})").valid,
               "workspace version must not be treated as the envelope version");
        for (auto revision : {"1.5", "-1", "\"2\"", "null", "9223372036854775808"}) {
            auto bad = std::format(R"({{"format":"nexus-sync-v1","revision":{},"updated_at_ms":1,"ciphertext_b64":"AQID"}})", revision);
            expect(!desktop::parse_sync_envelope_meta(bad).valid, "invalid revision cannot become a usable conflict marker");
        }
        auto staged = provider::open_workspace_sync_staged(sealed.envelope_json, "synthetic-passphrase", dir.string());
        expect(staged.result.ok && !staged.has_pending_secrets() && staged.commit_secrets().has_value(),
               "structured snapshot requires no temporary secret files");
        auto opened = provider::open_workspace_sync(sealed.envelope_json, "synthetic-passphrase", dir.string());
        expect(opened.ok && opened.revision == sealed.revision && opened.workspace_json.contains("example-only"),
               "open in-process and restore credentials");
        expect(!provider::open_workspace_sync(sealed.envelope_json, "different-passphrase", dir.string()).ok,
               "reject the wrong passphrase");
        expect(std::filesystem::is_empty(dir), "no intermediate workspace, URI, envelope or passphrase files");
        // Exercise the same relative create/rename as an imported OpenVPN CA,
        // reporting any filesystem error before the converter aggregates warnings.
        auto folder = dir / "managed";
        provider::SecretFileWrite files[]{{"ca.secret", "fixture", "ca.secret"}};
        auto saved = provider::write_secret_files_batch(folder, files);
        if (!saved) expect(false, saved.error());
        auto read = provider::read_safe_secret_file(folder, "ca.secret");
        if (!read) expect(false, read.error());
        expect(*read == "fixture", "batch-created secret round trip");
        auto replaced = provider::write_secret_file_memoized(folder, "ca.secret", "updated");
        if (!replaced) expect(false, replaced.error());
        expect(!replaced->created && provider::verify_secret_file_identity(folder, "ca.secret", replaced->identity),
               "memoized replacement uses the verified parent directory");
        auto src = dir / "source";
        auto dst = dir / "destination";
        auto advanced = desktop::convert_ovpn(
            "client\ndev tun\nremote vpn.example.net 1194 udp\nremote-random\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n", src);
        if (!advanced) expect(false, advanced.error());
        expect(advanced && advanced->outbounds.size() == 1 && advanced->outbounds.front().kind == "custom_kdl", "custom OpenVPN secret fixture");
        auto& item = advanced->outbounds.front();
        item.id = "ovpn";
        item.tag = desktop::make_outbound_tag(item.id);
        doc.outbounds.push_back(std::move(item));
        auto bundled = provider::seal_workspace_sync(desktop::workspace_to_json(doc), "sync-pass", "Desktop", src.string());
        expect(bundled.ok, "bundle an OpenVPN profile");
        auto pending = provider::open_workspace_sync_staged(bundled.envelope_json, "sync-pass", dst.string());
        expect(pending.result.ok && pending.has_pending_secrets() && pending.result.restored_secret_files.size() == 1,
               "decode managed secrets without publishing files");
        auto restored_path = std::filesystem::path(pending.result.restored_secret_files.front());
        expect(!std::filesystem::exists(restored_path), "no managed secret is written before local validation");
        expect(pending.commit_secrets().has_value() && !pending.has_pending_secrets() &&
               std::filesystem::is_regular_file(restored_path), "publish managed secrets only on commit");
        std::filesystem::remove_all(dir);
        auto probe = diagnostics::run_udp_probe({.kind = "invalid"});
        expect(!probe.ok && !probe.error.empty(), "validate probe input before network IO");
    }

    auto test_subscription_crud_and_latency_sync_v2() -> void {
        desktop::WorkspaceDocument doc = desktop::make_default_workspace();
        auto const base_subs = doc.subscriptions.size();
        auto bad = desktop_ui_helpers::upsert_subscription_v2(doc, "", "Bad", "node_list", "imported_graph", "file:///etc/passwd", "", "", "", "");
        expect(!bad.has_value(), "reject unsafe subscription scheme");
        auto rem = desktop_ui_helpers::upsert_subscription_v2(
            doc, "", "Provider-A", "full_config", "imported_graph", "https://sub.example.net/feed", "HK|JP", "Expire", "Nexus/2", "ob-relay");
        expect(rem.has_value() && rem->is_remote && doc.subscriptions.size() == base_subs + 1, "create v2 subscription");
        auto ren = desktop_ui_helpers::upsert_subscription_v2(
            doc, rem->id, "Provider-A-Renamed", "full_config", "raw_kdl", "https://sub.example.net/feed", "", "", "", "");
        bool renamed_ok = false;
        for (auto const& s : doc.subscriptions)
            if (s.id == rem->id && s.name == "Provider-A-Renamed" && s.full_config_mode == "raw_kdl") renamed_ok = true;
        expect(ren.has_value() && ren->updated && ren->id == rem->id && renamed_ok, "update v2 subscription in-place");

        desktop::OutboundItem n1{.id = "n-hk", .tag = desktop::make_outbound_tag("n-hk"), .name = "HK-01", .subscription_id = rem->id, .kind = "protocol"};
        n1.node = {.protocol = "vless", .server = "hk.example.net", .port = 443, .password = "11111111-1111-1111-1111-111111111111"};
        desktop::OutboundItem n2{.id = "n-eu", .tag = desktop::make_outbound_tag("n-eu"), .name = "DE-01", .subscription_id = "manual", .kind = "protocol"};
        n2.node = {.protocol = "trojan", .server = "de.example.net", .port = 443, .password = "secret"};
        doc.outbounds = {n1, n2};

        desktop::TelemetryStoreData tel{};
        desktop::TelemetryStoreData::Measurements live_ms{{n1.tag, 32}, {"DE-01", 118}};
        expect(tel.merge_latencies(doc.outbounds, live_ms), "merge live latencies by Core tag & name");
        expect(tel.entries.size() == 2, "merged telemetry contains both probed outbounds");
        auto prior = tel.entries[0].last_tested_ms;
        expect(!tel.merge_latencies(doc.outbounds, live_ms) && tel.entries[0].last_tested_ms == prior,
            "identical observations do not refresh telemetry timestamps");
        auto duplicate = doc.outbounds;
        duplicate[1].name = duplicate[0].name;
        expect(!tel.merge_latencies(duplicate, {{"HK-01", 60}}), "ignore ambiguous display names");
        expect(tel.merge_latencies(duplicate, {{n1.tag, 42}, {n2.id, 65}, {"HK-01", 60}}) &&
            tel.entries[0].delay_ms == 42 && tel.entries[1].delay_ms == 65, "tags and IDs distinguish equal names");
        duplicate[1].name = n1.tag;
        expect(tel.merge_latencies(duplicate, {{n1.tag, 44}, {n1.id, 112}}) &&
            tel.entries[0].delay_ms == 44 && tel.entries[1].delay_ms == 65,
            "a tag beats an ID and cannot be reused as another entry's display name");

        auto moved = desktop_ui_helpers::delete_subscription_safe(doc, rem->id);
        expect(moved == 1 && doc.subscriptions.size() == base_subs && doc.outbounds[0].subscription_id == "manual",
            "deleting subscription safely re-homes outbounds to manual");
    }
}

auto main() -> int {
    try {
        test_webdav_url_validation();
        test_passphrase_and_webdav_isolation_from_workspace();
        test_direct_workspace_operations();
        test_subscription_crud_and_latency_sync_v2();
        std::println("nexus-desktop-workspace-sync-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
