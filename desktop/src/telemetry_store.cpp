module desktop.telemetry_store;

import std;
import desktop.workspace_models;

namespace desktop {
    auto TelemetryStoreData::merge_latencies(std::span<OutboundItem const> outbounds, Measurements const& live) -> bool {
        if (live.empty() || outbounds.empty()) return false;
        // The control API supplies tags. An ID or display name is usable only
        // when it does not shadow a stronger key or identify multiple entries.
        struct Match {
            int priority = 0;
            OutboundItem const* outbound = nullptr;
        };
        std::pmr::monotonic_buffer_resource arena;
        std::pmr::unordered_map<std::string_view, Match> matches{&arena};
        matches.reserve(live.size());
        for (auto const& ob : outbounds) {
            auto match = [&](std::string_view key, int priority) {
                if (key.empty() || !live.contains(key)) return;
                auto& best = matches[key];
                if (priority > best.priority) best = {priority, &ob};
                else if (priority == best.priority) best.outbound = nullptr;
            };
            match(ob.tag, 3);
            match(ob.id, 2);
            match(ob.name, 1);
        }
        if (matches.empty()) return false;
        std::pmr::unordered_map<std::string_view, std::int64_t> pending{&arena};
        pending.reserve(matches.size());
        for (auto const& ob : outbounds) {
            for (std::string_view key : {std::string_view(ob.tag), std::string_view(ob.id), std::string_view(ob.name)}) {
                auto match = matches.find(key);
                if (match == matches.end() || match->second.outbound != &ob) continue;
                auto ms = live.at(key);
                if (ms <= 0) continue;
                pending.emplace(ob.id, ms);
                break;
            }
        }
        if (pending.empty()) return false;
        auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        bool changed = false;
        for (auto& entry : entries) {
            auto it = pending.find(entry.profile_id);
            if (it == pending.end()) continue;
            if (entry.delay_ms != it->second) {
                entry.delay_ms = it->second;
                entry.last_tested_ms = now;
                changed = true;
            }
            pending.erase(it);
            if (pending.empty()) return changed;
        }
        entries.reserve(entries.size() + pending.size());
        for (auto const& ob : outbounds) {
            if (auto it = pending.find(ob.id); it != pending.end()) {
                entries.push_back({.profile_id = ob.id, .delay_ms = it->second, .last_tested_ms = now});
            }
        }
        return true;
    }

    auto TelemetryStoreData::delay_index() const & -> DelayIndex {
        DelayIndex delays;
        delays.reserve(entries.size());
        for (auto const& e : entries) delays.insert_or_assign(e.profile_id, static_cast<int>(e.delay_ms));
        return delays;
    }

    auto prune_telemetry_entries(TelemetryStoreData& data, std::unordered_set<std::string> const& live_profile_ids) -> std::size_t {
        std::size_t before = data.entries.size();
        std::erase_if(data.entries, [&](ProfileTelemetryEntry const& e) {
            return !live_profile_ids.contains(e.profile_id);
        });
        if (!data.active_profile_id.empty() && !live_profile_ids.contains(data.active_profile_id)) {
            data.active_profile_id.clear();
        }
        return before - data.entries.size();
    }
}
