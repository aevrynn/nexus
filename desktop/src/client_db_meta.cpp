module;
#include "sqlite3.h"

module desktop.client_db;

import std;
import :schema;
import desktop.mini_json;
import desktop.workspace_json;
import desktop.workspace_models;

namespace desktop::db_detail {
    auto write_workspace_meta_rows(sqlite3* db, WorkspaceDocument const& doc) -> std::expected<void, std::string> {
        auto meta_st = prepare_stmt(
            db,
            "INSERT INTO workspace_meta(key, value_json) VALUES(?1, ?2) "
            "ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;");
        if (!meta_st) return std::unexpected(meta_st.error());
        auto put_meta = [&](std::string_view k, std::string_view v) -> std::expected<void, std::string> {
            ::sqlite3_reset(meta_st->get());
            bind_text(meta_st->get(), 1, k);
            bind_text(meta_st->get(), 2, v);
            if (::sqlite3_step(meta_st->get()) != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "upsert workspace_meta"));
            return {};
        };

        JsonArray rsets;
        rsets.reserve(doc.rule_sets.size());
        for (auto const& a : doc.rule_sets) rsets.push_back(ws_codec::rule_set_to_json(a));

        JsonArray hclients;
        hclients.reserve(doc.http_clients.size());
        for (auto const& hc : doc.http_clients) hclients.push_back(ws_codec::http_client_to_json(hc));

        if (auto r = put_meta("schema_version", "2"); !r) return r;
        if (auto r = put_meta("sync_revision", std::to_string(doc.revision)); !r) return r;
        if (auto r = put_meta("updated_at_ms", std::to_string(doc.updated_at_ms)); !r) return r;
        if (auto r = put_meta("active_config_mode", json_stringify(JsonValue(doc.active_config_mode), false)); !r) return r;
        if (auto r = put_meta("active_routing_scheme_id", json_stringify(JsonValue(doc.active_routing_scheme_id), false)); !r) return r;
        if (auto r = put_meta("dns", json_stringify(ws_codec::dns_to_json(doc.dns), false)); !r) return r;
        if (auto r = put_meta("rule_sets", json_stringify(JsonValue(std::move(rsets)), false)); !r) return r;
        if (auto r = put_meta("http_clients", json_stringify(JsonValue(std::move(hclients)), false)); !r) return r;
        if (auto r = put_meta("default_http_client", json_stringify(JsonValue(doc.default_http_client), false)); !r) return r;
        return {};
    }

    auto read_workspace_meta_rows(sqlite3* db, WorkspaceDocument& doc) -> std::expected<void, std::string> {
        auto st = prepare_stmt(db, "SELECT key, value_json FROM workspace_meta;");
        if (!st) return std::unexpected(st.error());
        int rc = SQLITE_OK;
        while ((rc = ::sqlite3_step(st->get())) == SQLITE_ROW) {
            auto k = col_text(st->get(), 0);
            auto v = col_text(st->get(), 1);
            if (k == "sync_revision") {
                std::int64_t n = 0;
                auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                if (ec == std::errc{}) doc.revision = n;
            } else if (k == "updated_at_ms") {
                std::int64_t n = 0;
                auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                if (ec == std::errc{}) doc.updated_at_ms = n;
            } else if (k == "active_config_mode") {
                if (auto p = json_parse(v); p && std::holds_alternative<std::string>(p->data))
                    doc.active_config_mode = std::get<std::string>(p->data);
            } else if (k == "active_routing_scheme_id") {
                if (auto p = json_parse(v); p && std::holds_alternative<std::string>(p->data))
                    doc.active_routing_scheme_id = std::get<std::string>(p->data);
            } else if (k == "dns") {
                if (auto p = json_parse(v); p && p->is_object())
                    doc.dns = ws_codec::dns_from_json(std::get<JsonObject>(p->data));
            } else if (k == "rule_sets") {
                if (auto p = json_parse(v); p && p->is_array()) {
                    for (auto const& e : std::get<JsonArray>(p->data))
                        if (e.is_object()) doc.rule_sets.push_back(ws_codec::rule_set_from_json(std::get<JsonObject>(e.data)));
                }
            } else if (k == "http_clients") {
                if (auto p = json_parse(v); p && p->is_array()) {
                    for (auto const& e : std::get<JsonArray>(p->data))
                        if (e.is_object()) doc.http_clients.push_back(ws_codec::http_client_from_json(std::get<JsonObject>(e.data)));
                }
            } else if (k == "default_http_client") {
                if (auto p = json_parse(v); p && std::holds_alternative<std::string>(p->data))
                    doc.default_http_client = std::get<std::string>(p->data);
            }
        }
        if (rc != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "read workspace_meta"));
        return {};
    }
}
