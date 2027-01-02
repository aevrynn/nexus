module;
#include "../../../include/nexus/protocol_http_record.h"
module relay:http_record_io;
import std;
import http2.client_types;
import http2.headers;
import capy;
import corosio;
import tls.byte_stream;

namespace relay::http_record {
    using Clock = std::chrono::steady_clock;
    using Deadline = std::optional<Clock::time_point>;
    using ByteError = tls::detail::ByteStreamError;

    struct Limits {
        std::size_t record_bytes, payload_bytes, output_payload;
    };

    inline auto fields(nx_http_tunnel_v1 const& api, void const* profile, unsigned kind,
        std::span<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output, nx_http_text status = {}) noexcept {
        std::array<nx_http_field, NX_HTTP_TUNNEL_FIELDS> scratch;
        auto count = api.headers(profile, kind, status, scratch.data());
        if (!count || count > scratch.size()) return output.first(0);
        std::ranges::transform(std::span(scratch).first(count), output.begin(), [](auto field) {
            return http2::FieldView{{field.name.data, field.name.size}, {field.value.data, field.value.size}};
        });
        return output.first(count);
    }

    inline auto wire_fields(std::span<http2::Header const> input,
        std::span<nx_http_field, 100> storage) noexcept {
        if (input.size() > storage.size()) return storage.first(0);
        std::ranges::transform(input, storage.begin(), [](auto const& field) {
            return nx_http_field{{field.name.data(), field.name.size()}, {field.value.data(), field.value.size()}};
        });
        return storage.first(input.size());
    }

    template<class Wire>
    class Stream {
        Wire& wire_;
        nx_http_record_v1 const& codec_;
        Limits limits_;
        nx_http_record record_{};
        std::size_t payload_read_ = 0;
        capy::async_mutex writer_;
        bool reading_ = false;

        struct Operation {
            Wire& wire;
            bool complete = false;
            ~Operation() { if (!complete) wire.cancel(); }
        };

        auto pull(std::span<std::uint8_t> output)
            -> std::expected<std::optional<std::size_t>, ByteError> {
            for (;;) {
                auto input = wire_.peek();
                if (!input) return std::unexpected(ByteError::protocol);
                if (!record_.wire_bytes && !input->empty()) {
                    auto status = codec_.inspect(input->first.data(), input->first.size(),
                        input->second.data(), input->second.size(), limits_.record_bytes,
                        limits_.payload_bytes, &record_);
                    if (status == NX_HTTP_RECORD_INCOMPLETE) {
                        auto state = wire_.remote_end();
                        if (!state || *state) return std::unexpected(ByteError::protocol);
                        return std::nullopt;
                    }
                    if (status != NX_HTTP_RECORD_READY || !record_.wire_bytes || record_.wire_bytes > input->size() ||
                        record_.payload_offset > record_.wire_bytes ||
                        record_.payload_bytes > record_.wire_bytes - record_.payload_offset ||
                        record_.payload_bytes > limits_.payload_bytes)
                        return std::unexpected(ByteError::protocol);
                }
                if (!record_.wire_bytes) {
                    auto end = wire_.remote_end();
                    if (!end) return std::unexpected(ByteError::protocol);
                    return *end ? std::optional<std::size_t>{0} : std::nullopt;
                }
                auto count = std::min(output.size(), record_.payload_bytes - payload_read_);
                auto offset = record_.payload_offset + payload_read_;
                if (count) {
                    auto first = std::min(count, input->first.size() - std::min(offset, input->first.size()));
                    if (first) std::memcpy(output.data(), input->first.data() + offset, first);
                    if (first != count)
                        std::memcpy(output.data() + first, input->second.data() + (offset + first - input->first.size()),
                                    count - first);
                }
                payload_read_ += count;
                if (payload_read_ == record_.payload_bytes) {
                    if (!wire_.consume(record_.wire_bytes)) return std::unexpected(ByteError::protocol);
                    record_ = {};
                    payload_read_ = 0;
                }
                if (count) return count;
            }
        }

    public:
        Stream(Wire& wire, nx_http_record_v1 const& codec, Limits limits) noexcept
            : wire_(wire), codec_(codec), limits_(limits) {}

        auto read(std::span<std::uint8_t> out, Clock::time_point until, bool preserve, Clock::time_point* touched)
            -> capy::task<std::expected<std::size_t, ByteError>> {
            if (reading_) co_return std::unexpected(ByteError::state);
            if (out.empty()) co_return std::size_t{0};
            Operation guard{wire_};
            reading_ = true;
            struct Read { bool& active; ~Read() { active = false; } } reading{reading_};
            while (Clock::now() < until) {
                auto value = pull(out);
                if (!value) co_return std::unexpected(value.error());
                if (*value) {
                    guard.complete = true;
                    if constexpr (requires { wire_.read_finished(); }) if (!**value) wire_.read_finished();
                    if (**value && touched) *touched = Clock::now();
                    co_return **value;
                }
                if (!co_await wire_.wait(until)) break;
            }
            if (Clock::now() < until) co_return std::unexpected(ByteError::io);
            guard.complete = preserve && !wire_.failed();
            co_return std::unexpected(ByteError::timeout);
        }

        auto send(std::span<std::uint8_t const> input, Clock::time_point until, Clock::time_point* touched) -> capy::task<bool> {
            if (input.empty()) {
                auto ready = !wire_.failed();
                if (ready && touched) *touched = Clock::now();
                co_return ready;
            }
            Operation guard{wire_};
            auto lock_op = writer_.scoped_lock();
            auto [error, lock] = writer_.is_locked() ? co_await corosio::timeout(std::move(lock_op), until)
                : co_await std::move(lock_op);
            if (error || Clock::now() >= until || !limits_.output_payload) co_return false;
            std::array<std::uint8_t, NX_HTTP_RECORD_PREFIX_CAPACITY> prefix;
            while (!input.empty()) {
                auto payload = input.first(std::min(input.size(), limits_.output_payload));
                std::size_t written = 0;
                if (codec_.prefix(payload.size(), limits_.payload_bytes, prefix.data(), &written)
                        != NX_HTTP_RECORD_READY || !written || written > prefix.size())
                    co_return false;
                if (!co_await wire_.send_borrowed({std::span(prefix).first(written), false, payload}, until))
                    co_return false;
                input = input.subspan(payload.size());
            }
            guard.complete = true;
            if (touched) *touched = Clock::now();
            co_return true;
        }

        auto close_output(Clock::time_point until) -> capy::task<bool> {
            Operation guard{wire_};
            auto lock_op = writer_.scoped_lock();
            auto [error, lock] = writer_.is_locked() ? co_await corosio::timeout(std::move(lock_op), until)
                : co_await std::move(lock_op);
            if (error || Clock::now() >= until) co_return false;
            guard.complete = co_await wire_.close_record_output(until);
            co_return guard.complete;
        }
    };
}
