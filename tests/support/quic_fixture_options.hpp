#pragma once
#include "stream_credentials.hpp"

namespace quic_test {
    namespace qa = relay::quic_app;
    using Bound = std::expected<std::unique_ptr<qa::Binding>,std::string>;

    inline auto hy2_config(std::string_view fields, bool server = false) -> Bound {
        stream_test::Credential file("test-password");
        auto path = file.path.generic_string();
        auto auth = server ? std::format(R"(user "test" password-file="{}")",path)
                           : std::format(R"(password-file "{}")",path);
        auto block = config::PluginSpec::parse_options(
            std::format("authentication {{ {}; }}\nquic {{ {}; }}\n",auth,fields));
        if (!block) return std::unexpected(std::move(block.error()));
        return qa::Binding::load({.library="builtin:hysteria2",.structured_options=std::move(*block)},server,nullptr);
    }
}
