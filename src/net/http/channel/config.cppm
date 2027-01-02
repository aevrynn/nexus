export module http.channel.config;
import std;

export namespace http::channel {
    enum class HttpVersion { http1, http2, http3 };

    struct Endpoint {
        std::string authority;
        HttpVersion version=HttpVersion::http2;
        auto operator==(Endpoint const&) const -> bool = default;
    };

    struct Download {
        Endpoint endpoint;
        std::string host,server_name,ca_file;
        std::uint16_t port=0;
        auto operator==(Download const&) const -> bool = default;
    };

    struct Profile {
        Endpoint endpoint;
        std::optional<Download> download;
        std::vector<std::pair<std::string,std::string>> headers;
        auto operator==(Profile const&) const -> bool = default;
    };
}
