module;
#include "../../../../include/nexus/protocol_buffer.h"
module shadowsocks.frame;
import std;
import net.record_reader;
import shadowsocks.chunk;
namespace shadowsocks {
    namespace {
        auto frame_error(ChunkError error) -> FrameError {
            return error==ChunkError::authentication_failed ? FrameError::authentication : FrameError::crypto;
        }
    }
    auto FrameEncoder::encode_wire(std::span<std::uint8_t const> payload) -> std::expected<std::span<std::uint8_t const>,FrameError> {
        if (!active_) return std::unexpected(FrameError::closed);
        if (payload.size()>65535) {
            active_=false;
            return std::unexpected(FrameError::invalid_length);
        }
        auto const total = std::size_t{18} + payload.size() + 16;
        if (wire_cap_ < total) {
            // Keep a common 16 KiB relay write below the maximum frame allocation.
            std::size_t const next_cap = total<=4096 ? 4096 : payload.size()<=16384 ? 16384+34 : 65535+34;
            wire_ = std::make_unique_for_overwrite<std::uint8_t[]>(next_cap);
            wire_cap_ = next_cap;
        }
        auto written=encode_into(payload,{wire_.get(),total});
        if (!written) return std::unexpected(written.error());
        return std::span<std::uint8_t const>(wire_.get(),*written);
    }
    auto FrameEncoder::encode_into(std::span<std::uint8_t const> payload, std::span<std::uint8_t> output)
        -> std::expected<std::size_t,FrameError> {
        if (!active_) return std::unexpected(FrameError::closed);
        active_=false;
        if (payload.size()>65535 || output.size()<payload.size()+34)
            return std::unexpected(FrameError::invalid_length);
        std::array<std::uint8_t,2> length{static_cast<std::uint8_t>(payload.size()>>8),static_cast<std::uint8_t>(payload.size())};
        auto first=cipher_.process_to(length,output.first<18>());
        if (!first || *first!=18) return std::unexpected(first ? FrameError::crypto : frame_error(first.error()));
        auto second=cipher_.process_to(payload,output.subspan(18,payload.size()+16));
        if (!second || *second!=payload.size()+16) return std::unexpected(second ? FrameError::crypto : frame_error(second.error()));
        active_=true;
        return 18+*second;
    }
    auto FrameEncoder::encode(std::span<std::uint8_t const> payload) -> std::expected<std::vector<std::uint8_t>,FrameError> {
        if (!active_) return std::unexpected(FrameError::closed);
        if (payload.size()>65535) {
            active_=false;
            return std::unexpected(FrameError::invalid_length);
        }
        std::vector<std::uint8_t> result(payload.size()+34);
        auto written=encode_into(payload,result);
        if (!written) return std::unexpected(written.error());
        return result;
    }
    namespace {
        struct DecodeState {
            ChunkCipher& cipher;
            FrameError error=FrameError::crypto;
            auto open(std::span<std::uint8_t const> input, std::span<std::uint8_t> output) -> int {
                auto result=cipher.process_to(input,output);
                if (!result) error=frame_error(result.error());
                return result && *result==output.size() ? 0 : -1;
            }
        };
        constexpr nx_record_v1 records{
            NX_RECORD_ABI, sizeof(nx_record_v1), 18, 65535+16, 65535,
            [](void* session, std::uint8_t const* header, std::size_t* body, std::size_t* plain) {
                std::array<std::uint8_t,2> bytes;
                if (static_cast<DecodeState*>(session)->open({header,18},bytes)) return -1;
                *plain=(std::size_t{bytes[0]}<<8)|bytes[1];
                *body=*plain+16;
                return 0;
            },
            [](void* session, std::uint8_t const* body, std::size_t size,
               std::uint8_t* output, std::size_t length) {
                return static_cast<DecodeState*>(session)->open({body,size},{output,length});
            }
        };
    }
    auto FrameDecoder::feed_span(std::span<std::uint8_t const> input, std::span<std::uint8_t> direct_out,
        std::vector<std::uint8_t>& overflow_out) -> std::expected<net::RecordStep,FrameError> {
        DecodeState state{cipher_,reader_.active() ? FrameError::crypto : FrameError::closed};
        auto step=reader_.feed(records,&state,input,direct_out,overflow_out);
        if (!step) return std::unexpected(state.error);
        return *step;
    }
    auto FrameDecoder::feed(std::span<std::uint8_t const> input) -> std::expected<FrameStep,FrameError> {
        std::vector<std::uint8_t> plain;
        auto step=feed_span(input,{},plain);
        if (!step) return std::unexpected(step.error());
        if (step->has_frame) return FrameStep{step->consumed,std::move(plain)};
        return FrameStep{step->consumed,std::nullopt};
    }
    auto FrameDecoder::finish() -> std::expected<void,FrameError> {
        if (!reader_.active()) return std::unexpected(FrameError::closed);
        if (!reader_.finish()) return std::unexpected(FrameError::truncated);
        return {};
    }
}
