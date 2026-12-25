export module desktop.regex_filter;

import std;

namespace desktop::filter_detail {
    enum class NfaOp : std::uint8_t { byte, branch, jump, begin, end, accept };
    using StateId = std::uint16_t;
    inline constexpr StateId kAbsent = std::numeric_limits<StateId>::max();
    using Alphabet = std::bitset<256>;

    struct NfaState {
        NfaOp op = NfaOp::byte;
        StateId next = kAbsent;
        StateId alternative = kAbsent;
        Alphabet bytes{};
    };
}

export namespace desktop {
    // Compile once and reuse the bounded Thompson NFA for every group member.
    class FilterMatcher {
        std::vector<filter_detail::NfaState> states_;
        filter_detail::StateId first_ = filter_detail::kAbsent;

    public:
        explicit FilterMatcher(std::string_view pattern) noexcept;
        FilterMatcher(FilterMatcher const&) = delete;
        auto operator=(FilterMatcher const&) -> FilterMatcher& = delete;

        [[nodiscard]] auto valid() const noexcept -> bool { return !states_.empty(); }
        [[nodiscard]] auto matches(std::string_view text) const noexcept -> bool;
    };
}
