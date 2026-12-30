module shadowsocks.header;
import std;
import crypto;
import shadowsocks.codec;

namespace shadowsocks {
    namespace {
        auto header_error(int rc) noexcept -> HeaderError {
            switch (rc) {
                case bad_type: return HeaderError::invalid_type;
                case bad_time: return HeaderError::invalid_timestamp;
                case bad_binding: return HeaderError::invalid_salt;
                case bad_address: return HeaderError::invalid_address;
                case bad_padding: return HeaderError::invalid_padding;
                default: return HeaderError::invalid_length;
            }
        }
    }
    auto make_request_header(std::span<std::uint8_t const> address, std::span<std::uint8_t const> padding,
                             std::span<std::uint8_t const> payload) -> std::expected<std::vector<std::uint8_t>,HeaderError> {
        if (address.empty() || address.size()>259) return std::unexpected(HeaderError::invalid_address);
        if (padding.size()>900) return std::unexpected(HeaderError::invalid_padding);
        auto prefix=address.size()+2+padding.size();
        if (payload.size()>65535-prefix) return std::unexpected(HeaderError::invalid_length);
        auto const& api=session_codec();
        if (!api) return std::unexpected(HeaderError::invalid_type);
        std::vector<std::uint8_t> result(prefix+payload.size());
        auto rc=(*api)->write_request(result.data(),result.size(),address.data(),address.size(),
                                      padding.data(),padding.size(),payload.data(),payload.size());
        if (rc) return std::unexpected(header_error(rc));
        return result;
    }
    auto parse_request_header(std::span<std::uint8_t const> bytes) -> std::expected<RequestHeader,HeaderError> {
        auto const& api=session_codec();
        if (!api) return std::unexpected(HeaderError::invalid_type);
        SessionFields fields{};
        auto rc=(*api)->read_request(bytes.data(),bytes.size(),&fields);
        if (rc) return std::unexpected(header_error(rc));
        if (fields.address_offset || !fields.address_size || fields.address_size>259 ||
            fields.payload_offset<fields.address_size+2 || fields.payload_offset>bytes.size())
            return std::unexpected(HeaderError::invalid_length);
        return RequestHeader{{bytes.begin(),bytes.begin()+fields.address_size},
                             {bytes.begin()+fields.payload_offset,bytes.end()}};
    }
    auto write_fixed_header(std::span<std::uint8_t> storage, bool response, std::uint64_t timestamp, std::uint16_t length,
                           std::span<std::uint8_t const> request_salt) -> std::expected<std::span<std::uint8_t const>,HeaderError> {
        auto const& api=session_codec();
        if (!api) return std::unexpected(HeaderError::invalid_type);
        auto rc=(*api)->write_fixed(storage.data(),storage.size(),response,timestamp,length,
                                    request_salt.data(),request_salt.size());
        if (rc) return std::unexpected(header_error(rc));
        if (request_salt.size()>32 || storage.size()<11+request_salt.size())
            return std::unexpected(HeaderError::invalid_length);
        return storage.first(11+request_salt.size());
    }
    auto parse_fixed_header(std::span<std::uint8_t const> bytes, bool response, std::uint64_t now,
                            std::span<std::uint8_t const> request_salt) -> std::expected<FixedHeader,HeaderError> {
        auto const& api=session_codec();
        if (!api) return std::unexpected(HeaderError::invalid_type);
        FixedHeader result{};
        std::size_t offset=0;
        auto rc=(*api)->read_fixed(bytes.data(),bytes.size(),response,now,request_salt.size(),
                                   &result.timestamp,&result.length,&offset);
        if (rc) return std::unexpected(header_error(rc));
        if (response && (offset>bytes.size() || request_salt.size()>bytes.size()-offset ||
            !crypto::constant_time_equal(bytes.subspan(offset,request_salt.size()),request_salt)))
            return std::unexpected(HeaderError::invalid_salt);
        return result;
    }
}
