module shadowsocks.frame;
import std;
import net.record_reader;
import shadowsocks.chunk;
import shadowsocks.codec;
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
        auto written=cipher_.frame(payload,output);
        if (!written) return std::unexpected(frame_error(written.error()));
        active_=true;
        return *written;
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
    auto FrameDecoder::feed_span(std::span<std::uint8_t const> input, std::span<std::uint8_t> direct_out,
        std::vector<std::uint8_t>& overflow_out) -> std::expected<net::RecordStep,FrameError> {
        if (!reader_.active()) return std::unexpected(FrameError::closed);
        auto step=reader_.feed(cipher_.records(),&cipher_.state(),input,direct_out,overflow_out);
        if (!step) return std::unexpected(step.error()==auth_failed ? FrameError::authentication : FrameError::crypto);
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
