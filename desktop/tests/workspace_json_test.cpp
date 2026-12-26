#include "sqlite3.h"

import std;
import desktop.client_db;
import desktop.telemetry_store;
import desktop.workspace_store;
import desktop.mini_json;
import desktop.workspace_json;
import desktop.workspace_models;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto test_incomplete_workspace_cannot_replace_storage() -> void {
        auto const dir = std::filesystem::temp_directory_path() /
            std::format("nx-workspace-json-{}", std::random_device{}());
        expect(std::filesystem::create_directory(dir), "create private test directory");
        {
            auto const path = dir / "test.db";
            auto db = desktop::ClientDatabase::open(path);
            auto doc = desktop::make_default_workspace();
            doc.outbounds.push_back({.id = "one", .name = "Example"});
            expect(db && db->save_workspace(doc), "save a workspace");
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(path.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK,
                "open independent writer");
            std::unique_ptr<sqlite3, decltype(&::sqlite3_close_v2)> peer(raw, ::sqlite3_close_v2);
            auto exec = [&](char const* sql) {
                expect(::sqlite3_exec(peer.get(), sql, nullptr, nullptr, nullptr) == SQLITE_OK, "edit test database");
            };
            exec("CREATE TEMP TABLE backup AS SELECT * FROM outbound_payloads;");
            auto check = [&] {
                expect(!db->load_workspace(), "do not accept a partial result");
                auto empty = desktop::make_default_workspace();
                expect(!db->save_workspace(empty) && !db->delete_outbound("one") &&
                       !db->set_outbound_pinned("one", true) && !db->update_group_selected_target("grp_proxy", "one"),
                    "do not let fallback state overwrite unread data");
                expect(!db->commit_pull_state_atomic(empty, "desktop_host", "{}", desktop::TelemetryStoreData{}),
                    "sync cannot overwrite unread data either");
            };
            exec("UPDATE outbound_payloads SET payload_json = 'invalid';");
            check();
            exec("DELETE FROM outbound_payloads;");
            check();
            exec("INSERT INTO outbound_payloads SELECT * FROM backup;"
                 "UPDATE workspace_meta SET value_json = '12bad' WHERE key = 'sync_revision';");
            check();
            exec("UPDATE workspace_meta SET value_json = '12' WHERE key = 'sync_revision';");
            auto restored = db->load_workspace();
            expect(restored && restored->revision == 12 && restored->outbounds.size() == 1 &&
                   restored->outbounds.front().id == "one" && restored->outbounds.front().tag == desktop::make_outbound_tag("one"),
                "successful reload restores the original outbound and generated tag");
            expect(db->save_workspace(*restored).has_value(), "saving resumes after a complete reload");
        }
        std::filesystem::remove_all(dir);
    }

    auto test_workspace_payload_formats() -> void {
        desktop::OutboundItem ob{.id = "one", .tag = "out-one", .name = "First"};
        ob.node.protocol = "http";
        ob.node.server = "example.org";
        auto const full = desktop::ws_codec::outbound_to_json(ob);
        auto const compact = desktop::ws_codec::outbound_payload_json(ob, ob.tag, ob.pinned);
        auto const parsed = desktop::json_parse(compact);
        expect(parsed && parsed->is_object() && compact.find(R"("extra":)") == std::string::npos,
            "database payload omits an empty protocol extension");
        auto restored = desktop::ws_codec::outbound_from_json(std::get<desktop::JsonObject>(parsed->data));
        auto const exported = desktop::json_stringify(full, false);
        expect(exported.contains(R"("extra":)") &&
               desktop::json_stringify(desktop::ws_codec::outbound_to_json(restored), false) == exported,
            "compact database rows and old full payloads export identically");
    }

    auto test_extension_field_order() -> void {
        desktop::OutboundItem item{.id = "x"};
        auto& extra = item.node.extra;
        extra.hy2_ports = "3300-3400";
        extra.tuic_udp_over_stream = true;
        extra.wg_listen_port = 65535;
        extra.wg_peers.push_back({.server = "example.org", .port = 8080, .allowed_ips = {"192.0.2.1/32"}});
        extra.masque_advertise_routes = {"198.51.100.0/24"};
        extra.ovpn_reneg_bytes = 1ULL << 63;
        extra.ovpn_key_direction = 1;
        extra.ovpn_pull_filters.push_back({.action = "ignore", .prefix = "route"});
        extra.finalmask_param = "last";
        auto encoded = desktop::ws_codec::outbound_to_json(item);
        auto& fields = std::get<desktop::JsonObject>(encoded.data);
        auto object = [](desktop::JsonObject& parent, std::string_view key) -> desktop::JsonObject& {
            auto it = std::ranges::find(parent, key, &desktop::JsonObject::value_type::first);
            expect(it != parent.end() && it->second.is_object(), "expected nested workspace object");
            return std::get<desktop::JsonObject>(it->second.data);
        };
        auto& options = object(object(fields, "node"), "extra");
        auto check = [&] {
            expect(desktop::ws_codec::outbound_from_json(fields).node.extra == extra,
                "read all extension fields regardless of order");
        };
        check();
        std::ranges::reverse(options);
        check();
        options.emplace_back("unknown", false);
        std::erase_if(options, [](auto const& entry) { return entry.first == "oc_dtls"; });
        check();
        auto sparse = desktop::json_parse(
            R"({"extra":{"wg_listen_port":65536,"hy2_ports":"a","hy2_\u0070orts":"b","oc_dtls":"bad","finalmask_type":"tail"}})");
        expect(sparse && sparse->is_object(), "sparse extension object");
        auto decoded = desktop::ws_codec::node_from_json(std::get<desktop::JsonObject>(sparse->data));
        expect(decoded.extra.wg_listen_port == 0 && decoded.extra.hy2_ports == "b" && decoded.extra.oc_dtls &&
               decoded.extra.finalmask_type == "tail", "missing, invalid and duplicate extension values follow field defaults");
    }

    auto test_workspace_json_strings_and_keys() -> void {
        auto parsed = desktop::json_parse(
            R"({"name":"first","empty":"","path":"dir\\子目录\/\uD83D\uDE80\nfile","na\u006de":"last"})");
        expect(parsed && parsed->is_object(), "escaped workspace strings");
        auto const& obj = std::get<desktop::JsonObject>(parsed->data);
        expect(obj.size() == 3 && obj.front().first == "name" && desktop::json_get_string(obj, "name") == "last",
            "duplicate keys compare decoded names and preserve order");
        expect(desktop::json_get_string(obj, "empty", "missing").empty() &&
               desktop::json_get_string(obj, "path") == "dir\\子目录/🚀\nfile",
            "plain UTF-8, JSON escapes and surrogate pairs can be mixed");
        expect(!desktop::json_parse("\"raw\ncontrol\"") && !desktop::json_parse(R"("bad\uDC00")") &&
               !desktop::json_parse(R"("dangling\)") && !desktop::json_parse(R"("open)"),
            "reject malformed strings");
        constexpr int field_count = 300; // More keys than the duplicate filter has bits.
        std::string many = "{";
        for (int i = 0; i < field_count; ++i) many += std::format("\"field{}\":{},", i, i);
        many += R"("field21":-1})";
        auto fields = desktop::json_parse(many);
        expect(fields && fields->is_object(), "large object parses");
        auto const& values = std::get<desktop::JsonObject>(fields->data);
        expect(values.size() == field_count && desktop::json_get_i64(values, "field21") == -1,
            "large objects retain duplicate semantics");
        for (int i = 0; i < field_count; ++i) {
            expect(desktop::json_get_i64(values, std::format("field{}", i), -2) == (i == 21 ? -1 : i),
                "collisions never overwrite a distinct key");
        }
    }

    auto test_workspace_json_numbers() -> void {
        auto parsed_big = desktop::json_parse(R"({"big": 1e300, "ok": 42.0})");
        expect(parsed_big.has_value() && parsed_big->is_object(), "json_parse big double");
        auto const& bobj = std::get<desktop::JsonObject>(parsed_big->data);
        expect(desktop::json_get_i64(bobj, "big", -9) == -9 && desktop::json_get_i64(bobj, "ok", -9) == 42,
            "json_get_i64 range-checks double before int64 cast");
    }
}

auto main() -> int {
    try {
        test_incomplete_workspace_cannot_replace_storage();
        test_workspace_payload_formats();
        test_extension_field_order();
        test_workspace_json_strings_and_keys();
        test_workspace_json_numbers();
        std::println("nexus-desktop-workspace-json-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
