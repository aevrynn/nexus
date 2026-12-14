#include "regex_filter.hpp"

#include <array>
#include <bitset>
#include <charconv>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace desktop {
    namespace {
        // Linear-time bounded Thompson NFA (ASCII case-insensitive, zero backtracking, ReDoS-immune).
        constexpr std::size_t kMaxPatternBytes = 512;
        constexpr std::size_t kMaxNfaStates = 512;
        constexpr unsigned kMaxGroupDepth = 16;

        enum class NfaOp : std::uint8_t { byte, branch, jump, begin, end, accept };
        using StateId = std::uint16_t;
        constexpr StateId kAbsent = std::numeric_limits<StateId>::max();
        using Alphabet = std::bitset<256>;

        struct NfaState {
            NfaOp op = NfaOp::byte;
            StateId next = kAbsent;
            StateId alternative = kAbsent;
            Alphabet bytes{};
        };

        auto set_icase_byte(Alphabet& mask, std::uint8_t b) noexcept -> void {
            mask.set(b);
            if (b >= 'a' && b <= 'z') mask.set(static_cast<std::uint8_t>(b - 'a' + 'A'));
            else if (b >= 'A' && b <= 'Z') mask.set(static_cast<std::uint8_t>(b - 'A' + 'a'));
        }

        struct NfaCompiler {
            struct Exit { StateId state; bool alternative = false; };
            struct Fragment { StateId first; std::vector<Exit> exits; };

            std::vector<NfaState> states;
            std::string_view pattern;
            unsigned depth = 0;

            auto peek() const noexcept -> char { return pattern.empty() ? '\0' : pattern.front(); }
            auto take(char wanted) noexcept -> bool {
                if (peek() != wanted) return false;
                pattern.remove_prefix(1);
                return true;
            }
            auto emit(NfaState st) -> StateId {
                if (states.size() >= kMaxNfaStates) return kAbsent;
                auto id = static_cast<StateId>(states.size());
                states.push_back(st);
                return id;
            }
            auto patch(std::span<Exit const> exits, StateId target) noexcept -> void {
                for (auto [state, alt] : exits) {
                    auto& inst = states[state];
                    (alt ? inst.alternative : inst.next) = target;
                }
            }
            auto escaped(std::uint8_t& byte, Alphabet& mask) -> bool {
                if (pattern.empty()) return false;
                auto eb = static_cast<unsigned char>(pattern.front());
                pattern.remove_prefix(1);
                switch (eb) {
                case 'n': byte = '\n'; return true;
                case 'r': byte = '\r'; return true;
                case 't': byte = '\t'; return true;
                case 'w':
                    for (unsigned i = 'a'; i <= 'z'; ++i) { mask.set(i); mask.set(i - 'a' + 'A'); }
                    mask.set('_');
                    [[fallthrough]];
                case 'd':
                    for (unsigned i = '0'; i <= '9'; ++i) mask.set(i);
                    return true;
                case 's':
                    for (unsigned char c : std::string_view(" \t\n\r\f\v")) mask.set(c);
                    return true;
                case 'W':
                    for (unsigned i = 'a'; i <= 'z'; ++i) { mask.set(i); mask.set(i - 'a' + 'A'); }
                    for (unsigned i = '0'; i <= '9'; ++i) mask.set(i);
                    mask.set('_');
                    mask.flip();
                    return true;
                case 'D':
                    for (unsigned i = '0'; i <= '9'; ++i) mask.set(i);
                    mask.flip();
                    return true;
                case 'S':
                    for (unsigned char c : std::string_view(" \t\n\r\f\v")) mask.set(c);
                    mask.flip();
                    return true;
                default:
                    if (!std::string_view(R"(\.^$|?*+()[]{}-/_ )").contains(static_cast<char>(eb))) return false;
                    byte = eb;
                    return true;
                }
            }
            auto class_member(std::uint8_t& byte, Alphabet& mask) -> bool {
                if (pattern.empty() || peek() == ']') return false;
                if (take('\\')) return escaped(byte, mask);
                byte = static_cast<std::uint8_t>(pattern.front());
                pattern.remove_prefix(1);
                return true;
            }
            auto bracket() -> std::optional<Alphabet> {
                bool negated = take('^');
                Alphabet selected;
                while (peek() != ']') {
                    std::uint8_t first = 0;
                    Alphabet generated;
                    if (!class_member(first, generated)) return std::nullopt;
                    if (generated.any()) {
                        selected |= generated;
                        continue;
                    }
                    if (pattern.size() >= 2 && peek() == '-' && pattern[1] != ']') {
                        pattern.remove_prefix(1);
                        std::uint8_t last = 0;
                        if (!class_member(last, generated) || generated.any() || first > last) return std::nullopt;
                        for (unsigned i = first; i <= last; ++i) set_icase_byte(selected, static_cast<std::uint8_t>(i));
                    } else {
                        set_icase_byte(selected, first);
                    }
                }
                pattern.remove_prefix(1);
                if (selected.none()) return std::nullopt;
                if (negated) selected.flip();
                return selected;
            }
            auto atom() -> std::optional<Fragment> {
                if (take('(')) {
                    if (++depth > kMaxGroupDepth) return std::nullopt;
                    if (pattern.starts_with("?:")) pattern.remove_prefix(2);
                    else if (pattern.starts_with("?i:")) pattern.remove_prefix(3);
                    auto value = alternation();
                    if (!value || !take(')')) return std::nullopt;
                    --depth;
                    return value;
                }
                NfaState state{NfaOp::byte};
                if (take('^')) state.op = NfaOp::begin;
                else if (take('$')) state.op = NfaOp::end;
                else if (take('.')) state.bytes.set().reset('\n');
                else if (take('[')) {
                    auto mask = bracket();
                    if (!mask) return std::nullopt;
                    state.bytes = *mask;
                } else if (take('\\')) {
                    std::uint8_t byte = 0;
                    if (!escaped(byte, state.bytes)) return std::nullopt;
                    if (state.bytes.none()) set_icase_byte(state.bytes, byte);
                } else {
                    if (pattern.empty() || std::string_view("|)*+?{}]").contains(peek())) return std::nullopt;
                    set_icase_byte(state.bytes, static_cast<std::uint8_t>(pattern.front()));
                    pattern.remove_prefix(1);
                }
                auto idx = emit(state);
                if (idx == kAbsent) return std::nullopt;
                return Fragment{idx, {{idx, false}}};
            }
            auto quantify(Fragment item, char q) -> std::optional<Fragment> {
                auto split = emit({NfaOp::branch, item.first, kAbsent});
                if (split == kAbsent) return std::nullopt;
                if (q == '?') item.exits.push_back({split, true});
                else {
                    patch(item.exits, split);
                    item.exits = {{split, true}};
                }
                if (q != '+') item.first = split;
                return item;
            }
            auto count() -> std::optional<unsigned> {
                unsigned val = 0;
                auto [end, ec] = std::from_chars(pattern.data(), pattern.data() + pattern.size(), val);
                if (ec != std::errc{}) return std::nullopt;
                pattern.remove_prefix(static_cast<std::size_t>(end - pattern.data()));
                return val;
            }
            auto counted(Fragment first, std::string_view atom_text, std::size_t first_state) -> std::optional<Fragment> {
                auto minimum = count();
                if (!minimum) return std::nullopt;
                auto maximum = minimum;
                if (take(',')) maximum = count();
                if (!take('}') || (maximum && *maximum < *minimum)) return std::nullopt;
                if (*minimum >= kMaxNfaStates || (maximum && *maximum >= kMaxNfaStates)) return std::nullopt;
                if (maximum == 0) {
                    states.resize(first_state);
                    auto pass = emit({NfaOp::jump});
                    if (pass == kAbsent) return std::nullopt;
                    return Fragment{pass, {{pass, false}}};
                }
                unsigned const copies = maximum.value_or(*minimum + 1);
                std::optional<Fragment> combined;
                for (unsigned i = 0; i < copies; ++i) {
                    std::optional<Fragment> next;
                    if (i == 0) next = std::move(first);
                    else {
                        auto tail = std::exchange(pattern, atom_text);
                        next = atom();
                        pattern = tail;
                    }
                    if (!next) return std::nullopt;
                    if (i >= *minimum) next = quantify(std::move(*next), maximum ? '?' : '*');
                    if (!next) return std::nullopt;
                    if (!combined) combined = std::move(next);
                    else {
                        patch(combined->exits, next->first);
                        combined->exits = std::move(next->exits);
                    }
                }
                return combined;
            }
            auto repetition() -> std::optional<Fragment> {
                auto start = pattern;
                auto first_state = states.size();
                bool const assertion = peek() == '^' || peek() == '$';
                auto item = atom();
                if (!item || pattern.empty() || !std::string_view("*+?{").contains(peek())) return item;
                if (assertion) return std::nullopt;
                char const q = pattern.front();
                auto atom_text = start.substr(0, start.size() - pattern.size());
                pattern.remove_prefix(1);
                auto res = (q == '{') ? counted(std::move(*item), atom_text, first_state) : quantify(std::move(*item), q);
                if (res) (void)take('?'); // Lazy modifier is equivalent for boolean search.
                return res;
            }
            auto sequence() -> std::optional<Fragment> {
                auto combined = repetition();
                while (combined && !pattern.empty() && peek() != '|' && peek() != ')') {
                    auto next = repetition();
                    if (!next) return std::nullopt;
                    patch(combined->exits, next->first);
                    combined->exits = std::move(next->exits);
                }
                return combined;
            }
            auto alternation() -> std::optional<Fragment> {
                auto combined = sequence();
                while (combined && take('|')) {
                    auto right = sequence();
                    if (!right) return std::nullopt;
                    auto split = emit({NfaOp::branch, combined->first, right->first});
                    if (split == kAbsent) return std::nullopt;
                    combined->first = split;
                    combined->exits.insert(combined->exits.end(), right->exits.begin(), right->exits.end());
                }
                return combined;
            }
        };
    }

    struct CompiledFilterPattern {
        std::vector<NfaState> states;
        StateId first = kAbsent;

        [[nodiscard]] auto search(std::string_view text) const noexcept -> bool {
            struct StateSet {
                std::bitset<kMaxNfaStates> seen;
                std::array<StateId, kMaxNfaStates> pending{};
                std::size_t size = 0;
                auto add(StateId idx) noexcept -> void {
                    if (idx == kAbsent || seen.test(idx)) return;
                    seen.set(idx);
                    pending[size++] = idx;
                }
                auto clear() noexcept -> void { seen.reset(); size = 0; }
            };
            StateSet sets[2];
            auto* cur = &sets[0];
            auto* nxt = &sets[1];
            for (std::size_t pos = 0;; ++pos) {
                bool const at_end = (pos == text.size());
                unsigned char const b = at_end ? 0 : static_cast<unsigned char>(text[pos]);
                cur->add(first);
                for (std::size_t i = 0; i < cur->size; ++i) {
                    auto const& st = states[cur->pending[i]];
                    switch (st.op) {
                    case NfaOp::accept: return true;
                    case NfaOp::branch: cur->add(st.next); cur->add(st.alternative); break;
                    case NfaOp::jump: cur->add(st.next); break;
                    case NfaOp::begin: if (pos == 0) cur->add(st.next); break;
                    case NfaOp::end: if (at_end) cur->add(st.next); break;
                    case NfaOp::byte: if (!at_end && st.bytes.test(b)) nxt->add(st.next); break;
                    }
                }
                if (at_end) return false;
                cur->clear();
                std::swap(cur, nxt);
            }
        }
    };

    FilterMatcher::FilterMatcher(std::string const& pattern) noexcept {
        if (pattern.empty() || pattern.size() > kMaxPatternBytes || pattern.contains('\0')) return;
        try {
            std::string_view sv(pattern);
            if (sv.starts_with("(?i)")) sv.remove_prefix(4);
            if (sv.empty()) return;
            NfaCompiler compiler{.states = {}, .pattern = sv};
            auto expr = compiler.alternation();
            if (!expr || !compiler.pattern.empty()) return;
            auto accept = compiler.emit({NfaOp::accept});
            if (accept == kAbsent) return;
            compiler.patch(expr->exits, accept);
            auto* compiled = new CompiledFilterPattern();
            compiled->first = expr->first;
            compiled->states = std::move(compiler.states);
            impl = compiled;
        } catch (...) {
            impl = nullptr;
        }
    }

    FilterMatcher::~FilterMatcher() {
        delete impl;
    }

    auto FilterMatcher::matches(std::string const& text) const noexcept -> bool {
        if (!impl) return false;
        return impl->search(text);
    }
}
