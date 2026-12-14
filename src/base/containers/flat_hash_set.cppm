export module containers.flat_hash_set;
import containers.flat_hash_map;
import std;

export namespace containers {
    // Open-addressed SwissTable flat hash set built on FlatHashMap with transparent lookup support.
    template<class Key, class Hash = FlatHash<Key>, class Eq = std::equal_to<Key>>
    class FlatHashSet {
        struct Empty {};
        using Map = FlatHashMap<Key, Empty, Hash, Eq>;
        Map map_;

    public:
        struct const_iterator {
            using Inner = typename Map::const_iterator;
            using value_type = Key const;
            using difference_type = std::ptrdiff_t;
            Inner it{};
            [[nodiscard]] auto operator*() const noexcept -> Key const& { return it->first; }
            [[nodiscard]] auto operator->() const noexcept -> Key const* { return &it->first; }
            auto operator++() noexcept -> const_iterator& { ++it; return *this; }
            auto operator++(int) noexcept -> const_iterator { auto tmp = *this; ++it; return tmp; }
            [[nodiscard]] friend auto operator==(const_iterator const& a, const_iterator const& b) noexcept -> bool {
                return a.it == b.it;
            }
        };
        using iterator = const_iterator;

        FlatHashSet() = default;
        ~FlatHashSet() noexcept = default;
        FlatHashSet(FlatHashSet const&) = default;
        auto operator=(FlatHashSet const&) -> FlatHashSet& = default;
        FlatHashSet(FlatHashSet&&) noexcept = default;
        auto operator=(FlatHashSet&&) noexcept -> FlatHashSet& = default;
        explicit FlatHashSet(std::size_t bucket_count) { map_.reserve(bucket_count); }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return map_.size(); }
        [[nodiscard]] auto empty() const noexcept -> bool { return map_.empty(); }
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return map_.capacity(); }
        auto reserve(std::size_t n) -> void { map_.reserve(n); }
        auto clear() noexcept -> void { map_.clear(); }

        [[nodiscard]] auto begin() const noexcept -> const_iterator { return {map_.begin()}; }
        [[nodiscard]] auto end() const noexcept -> const_iterator { return {map_.end()}; }
        [[nodiscard]] auto cbegin() const noexcept -> const_iterator { return begin(); }
        [[nodiscard]] auto cend() const noexcept -> const_iterator { return end(); }

        template<class K>
        [[nodiscard]] auto find(K const& k) const -> const_iterator { return {map_.find(k)}; }
        template<class K>
        [[nodiscard]] auto contains(K const& k) const -> bool { return map_.contains(k); }
        template<class K>
        [[nodiscard]] auto count(K const& k) const -> std::size_t { return map_.contains(k) ? 1u : 0u; }

        auto insert(Key const& k) -> std::pair<const_iterator, bool> {
            auto [it, ins] = map_.try_emplace(k, Empty{});
            return {{it}, ins};
        }
        auto insert(Key&& k) -> std::pair<const_iterator, bool> {
            auto [it, ins] = map_.try_emplace(std::move(k), Empty{});
            return {{it}, ins};
        }
        template<class K>
        auto emplace(K&& k) -> std::pair<const_iterator, bool> {
            auto [it, ins] = map_.try_emplace(std::forward<K>(k), Empty{});
            return {{it}, ins};
        }

        auto erase(const_iterator it) noexcept -> const_iterator { return {map_.erase(it.it)}; }
        template<class K>
        auto erase(K const& k) -> std::size_t { return map_.erase(k); }
    };

    using FlatStringSet = FlatHashSet<std::string, FlatStringHash, std::equal_to<>>;
}
