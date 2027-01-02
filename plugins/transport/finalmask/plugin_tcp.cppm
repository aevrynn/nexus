module;
#include <nexus/protocol_stream_transform.h>
export module plugin.finalmask.tcp;
import std;
import plugin.finalmask.options;
import plugin.finalmask.tcp_config;

export namespace nexus::finalmask {
    extern nx_stream_transform_v1 const stream_transform;
}

module :private;

namespace nexus::finalmask {
    namespace {
        using Input = std::span<Byte const>;
        auto part(Input input) noexcept -> nx_stream_transform_part { return {input.data(), input.size()}; }

        class TcpStream {
            TcpProfile const& profile_;
            std::size_t receive_index_ = 0, scanned_ = 0, matched_ = 0;
            std::uint32_t writes_ = 0, splits_ = 0;
            std::size_t offset_ = 0, hello_end_ = 0;
            bool fragment_ = false, prefix_pending_ = false;
            std::array<Byte, 5> record_{};

            auto chunk(std::size_t remaining, nx_stream_transform_write& write) noexcept -> std::size_t {
                auto const& rule = *profile_.fragment;
                if (splits_) write.delay_ms = random_in_range(*profile_.crypto, rule.interval);
                ++splits_;
                if (rule.max_split && splits_ >= rule.max_split) return remaining;
                return std::min<std::size_t>(remaining, random_in_range(*profile_.crypto, rule.length));
            }

            auto send_hello(Input data, nx_stream_transform_write& write) noexcept -> int {
                if (std::exchange(prefix_pending_, false)) {
                    write.parts[0] = part(profile_.prefix);
                    return NX_MORE;
                }
                if (offset_ < hello_end_) {
                    auto count = chunk(hello_end_ - offset_, write);
                    record_ = {data[0], data[1], data[2], static_cast<Byte>(count >> 8), static_cast<Byte>(count)};
                    write.parts[0] = part(record_);
                    write.parts[1] = part(data.subspan(offset_, count));
                    offset_ += count;
                    return offset_ == data.size() ? NX_PASSTHROUGH : NX_MORE;
                }
                write.parts[0] = part(data.subspan(offset_));
                return NX_PASSTHROUGH;
            }

        public:
            explicit TcpStream(TcpProfile const& profile) noexcept : profile_(profile) {}

            auto receive(Input data, std::size_t& consumed) noexcept -> int {
                consumed = 0;
                while (receive_index_ < profile_.receive.size() && consumed < data.size()) {
                    auto const& prefix = profile_.receive[receive_index_];
                    if (prefix.delimiter.empty()) {
                        auto skip = std::min(prefix.strip - scanned_, data.size() - consumed);
                        scanned_ += skip;
                        consumed += skip;
                        if (scanned_ < prefix.strip) break;
                    } else {
                        while (consumed < data.size() && matched_ < prefix.delimiter.size()) {
                            if (++scanned_ > 16384) return -1;
                            auto byte = data[consumed++];
                            while (matched_ && prefix.delimiter[matched_] != byte) matched_ = prefix.overlap[matched_ - 1];
                            if (prefix.delimiter[matched_] == byte) ++matched_;
                        }
                        if (matched_ < prefix.delimiter.size()) break;
                    }
                    scanned_ = matched_ = 0;
                    ++receive_index_;
                }
                return receive_index_ == profile_.receive.size() ? NX_PASSTHROUGH : NX_MORE;
            }

            auto send(Input data, bool first, nx_stream_transform_write& write) noexcept -> int {
                auto prefix = Input(profile_.prefix);
                auto const& rule = profile_.fragment;
                if (first) {
                    ++writes_;
                    offset_ = hello_end_ = splits_ = 0;
                    fragment_ = rule && !rule->tls_hello && writes_ >= rule->writes.from && writes_ <= rule->writes.to;
                    if (rule && rule->tls_hello && writes_ == 1 && data.size() >= 6 && data[0] == 0x16 && data[1] == 0x03) {
                        auto end = 5u + (std::size_t{data[3]} << 8) + data[4];
                        if (end > 5 && end <= data.size()) {
                            hello_end_ = end;
                            offset_ = 5;
                            prefix_pending_ = !prefix.empty();
                        }
                    }
                }
                if (hello_end_) return send_hello(data, write);
                if (writes_ != 1) prefix = {};
                auto total = prefix.size() + data.size();
                auto size = fragment_ ? chunk(total - offset_, write) : total - offset_;
                if (offset_ < prefix.size()) {
                    auto prefix_size = std::min(size, prefix.size() - offset_);
                    write.parts[0] = part(prefix.subspan(offset_, prefix_size));
                    write.parts[1] = part(data.first(size - prefix_size));
                } else {
                    write.parts[0] = part(data.subspan(offset_ - prefix.size(), size));
                }
                offset_ += size;
                if (offset_ != total) return NX_MORE;
                if (!rule || rule->tls_hello || writes_ >= rule->writes.to) return NX_PASSTHROUGH;
                return NX_READY;
            }
        };

        auto configure(nx_key_services_v1 const* crypto, nx_options_v1 const* options, std::uint32_t* flags)
            noexcept -> void* {
            if (!flags) return nullptr;
            try {
                auto profile = tcp_profile(crypto, options);
                if (!profile) return nullptr;
                *flags = profile->receive.empty() ? 0u : NX_STREAM_TRANSFORM_RECEIVE;
                if (!profile->prefix.empty() || profile->fragment)
                    *flags |= NX_STREAM_TRANSFORM_SEND | NX_STREAM_TRANSFORM_LOW_LATENCY;
                return profile.release();
            } catch (...) { return nullptr; }
        }

        auto release(void* profile) noexcept -> void { delete static_cast<TcpProfile*>(profile); }

        auto open(void const* profile) noexcept -> void* {
            if (!profile) return nullptr;
            try { return new TcpStream(*static_cast<TcpProfile const*>(profile)); }
            catch (...) { return nullptr; }
        }

        auto close(void* instance) noexcept -> void { delete static_cast<TcpStream*>(instance); }

        auto receive(void* instance, Byte const* data, std::size_t size, std::size_t* consumed) noexcept -> int {
            if (!instance || !data || !size || !consumed) return -1;
            return static_cast<TcpStream*>(instance)->receive({data, size}, *consumed);
        }

        auto send(void* instance, Byte const* data, std::size_t size, int first,
                  nx_stream_transform_write* write) noexcept -> int {
            if (!instance || !data || !size || !write) return -1;
            *write = {};
            return static_cast<TcpStream*>(instance)->send({data, size}, first != 0, *write);
        }
    }

    nx_stream_transform_v1 const stream_transform{
        NX_STREAM_TRANSFORM_ABI, sizeof(nx_stream_transform_v1), configure, release, open, close, receive, send,
    };
}
