module control_api.ssmapi_bridge;
import std;
import config.service_types;
import control_api.ssmapi;
import relay;

namespace control_api {
    SsmApiBridge::State::State(std::string path, std::uint32_t interval_ms)
        : prefix(std::move(path)), interval(std::max<std::uint32_t>(interval_ms, 1000u)),
          next_save(std::chrono::steady_clock::now() + interval) {}

    SsmApiBridge::State::~State() { flush(); }

    auto SsmApiBridge::State::flush() noexcept -> void {
        if (cache_path.empty()) return;
        try {
            store.sync_stats();
            auto const revision = store.revision();
            if (revision != saved_revision && store.save_to_file(cache_path)) saved_revision = revision;
        } catch (...) {
            // Keep the previous revision so the next poll can retry the write.
        }
    }

    auto SsmApiBridge::mount(std::shared_ptr<relay::ListenerUserDirectory> users,
        config::SsmApiConfig const& cfg) -> std::expected<void, std::string> {
        if (!cfg.enabled) {
            state_.reset();
            return {};
        }
        auto prefix = cfg.prefix.empty() ? std::string{"/ssmapi"} : cfg.prefix;
        while (prefix.size() > 1 && prefix.back() == '/') prefix.pop_back();
        if (prefix == "/" || !prefix.starts_with('/'))
            return std::unexpected("ssmapi prefix must be a non-root absolute path starting with '/'");
        if (state_) return std::unexpected("listener user API is already mounted");
        auto next = std::make_unique<State>(std::move(prefix), cfg.cache_save_interval_ms);
        if (!cfg.cache_path.empty()) {
            auto loaded = next->store.load_from_file(cfg.cache_path);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
        }
        if (auto ok = next->store.bind_directory(std::move(users)); !ok) return ok;
        // Only a successful restore may arm the final cache write.
        next->saved_revision = next->store.revision();
        next->cache_path = cfg.cache_path;
        state_ = std::move(next);
        return {};
    }
}
