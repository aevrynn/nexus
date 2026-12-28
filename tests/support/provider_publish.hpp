#pragma once

// Simulate a publisher that accepted the expanded configuration. Keep the
// candidate so tests can drive the same deadlines and retries as provider watch.
auto publish_provider(std::string_view input, std::string_view path)
    -> std::expected<cli::ProxyProviderManager::StagedReload, std::string> {
    auto candidate = cli::ProxyProviderManager::prepare_readonly(input, path, true);
    if (!candidate) return candidate;
    if (auto cfg = config::parse_kdl(candidate->expanded_kdl); !cfg) return std::unexpected(std::move(cfg.error()));
    if (auto saved = candidate->persist_secrets(); !saved) return std::unexpected(std::move(saved.error()));
    candidate->published();
    return candidate;
}
