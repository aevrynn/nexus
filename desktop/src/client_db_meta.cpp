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
            auto const key = col_text_view(st->get(), 0);
            auto const raw = col_text_view(st->get(), 1);
            if (key == "sync_revision" || key == "updated_at_ms") {
                auto& value = key == "sync_revision" ? doc.revision : doc.updated_at_ms;
                auto [end, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), value);
                if (ec != std::errc{} || end != raw.data() + raw.size()) return std::unexpected("invalid workspace counter");
            } else if (key == "active_config_mode" || key == "active_routing_scheme_id" || key == "default_http_client") {
                auto value = json_parse(raw);
                if (!value || !value->is_string()) return std::unexpected("invalid workspace string");
                auto& field = key == "active_config_mode" ? doc.active_config_mode
                    : key == "active_routing_scheme_id" ? doc.active_routing_scheme_id : doc.default_http_client;
                field = std::move(std::get<std::string>(value->data));
            } else if (key == "dns") {
                auto value = json_parse(raw);
                if (!value || !value->is_object()) return std::unexpected("invalid workspace DNS");
                doc.dns = ws_codec::dns_from_json(std::get<JsonObject>(value->data));
            } else if (key == "rule_sets" || key == "http_clients") {
                auto value = json_parse(raw);
                if (!value || !value->is_array()) return std::unexpected("invalid workspace list");
                for (auto const& item : std::get<JsonArray>(value->data)) {
                    if (!item.is_object()) return std::unexpected("invalid workspace list entry");
                    auto const& obj = std::get<JsonObject>(item.data);
                    if (key == "rule_sets") doc.rule_sets.push_back(ws_codec::rule_set_from_json(obj));
                    else doc.http_clients.push_back(ws_codec::http_client_from_json(obj));
                }
            }
        }
        if (rc != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "read workspace_meta"));
        return {};
    }
}
