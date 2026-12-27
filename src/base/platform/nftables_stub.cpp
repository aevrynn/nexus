module platform.nftables;
import std;

namespace platform::nftables {
    auto encode(std::string_view, Redirect const*, std::uint32_t, bool) -> std::expected<Transaction, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    auto encode_staged(std::string_view, Redirect const&, std::uint32_t, std::uint32_t, std::span<std::string const>,
        std::span<std::string const>, bool, bool) -> std::expected<StagedPlan, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    auto encode_cleanup_staged(std::string_view, std::span<std::string const>, std::span<std::string const>,
        std::uint32_t) -> std::expected<Transaction, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    auto Table::close_socket() noexcept -> void { socket_ = -1; }
    auto Table::exchange(Transaction const&, Clock::time_point) -> ExchangeResult {
        return {std::make_error_code(std::errc::operation_not_supported), false};
    }
    auto Table::probe_local_fib(Clock::time_point) -> std::expected<bool,std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    Table::~Table() = default;
    auto Table::start(Redirect const&, Clock::time_point) -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }
    auto Table::replace(Redirect const&, Clock::time_point) -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }
    auto Table::stop(Clock::time_point) -> std::error_code { return {}; }
}
