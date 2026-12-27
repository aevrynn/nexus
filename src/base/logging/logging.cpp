module logging;
import std;
import containers.ring_queue;
import logging.record;

namespace logging {
    namespace {
        constexpr std::uint8_t active = 1;
        constexpr std::uint8_t closed = 2;
        constexpr auto report_interval = std::chrono::seconds(1);

        using AtomicDrops = std::array<std::array<std::atomic<std::uint64_t>, level_count>, domain_count>;
    }

    struct ProducerState {
        containers::SpscRingQueue<queue_capacity> queue;
        std::unique_ptr<LogSlot[]> slots{std::make_unique_for_overwrite<LogSlot[]>(queue_capacity)};
        std::atomic<std::uint8_t> gate{0};
        std::atomic<std::size_t> outstanding{0};
        std::atomic<std::size_t> high_water{0};
        AtomicDrops dropped{};
        Logger::Wake* wake = nullptr;
    };

    auto Producer::reserve(this Producer const& self, Domain domain, Level level) noexcept
        -> std::expected<LogSlot*, Submit> {
        auto& state = *self.state_;
        std::uint8_t idle = 0;
        if (!state.gate.compare_exchange_strong(idle, active, std::memory_order_acquire))
            return std::unexpected((idle & closed) ? Submit::closed : Submit::busy);

        auto free = state.queue.writable();
        if (free == 0 || (free * 100 < queue_capacity * 15 && level < Level::warn)) {
            state.dropped[std::to_underlying(domain)][std::to_underlying(level)]
                .fetch_add(1, std::memory_order_relaxed);
            auto prior = state.gate.fetch_and(closed, std::memory_order_release);
            if (prior & closed) state.wake->signal();
            return std::unexpected(Submit::dropped);
        }
        state.outstanding.fetch_add(1, std::memory_order_relaxed);
        auto depth = queue_capacity - free + 1;
        if (depth > state.high_water.load(std::memory_order_relaxed))
            state.high_water.store(depth, std::memory_order_relaxed);
        return &state.slots[state.queue.tail()];
    }

    auto Producer::publish(this Producer const& self) noexcept -> void { self.state_->queue.commit(); }

    auto Producer::release(this Producer const& self, bool committed) noexcept -> void {
        auto& state = *self.state_;
        if (!committed) state.outstanding.fetch_sub(1, std::memory_order_relaxed);
        auto prior = state.gate.fetch_and(closed, std::memory_order_release);
        if (committed || (prior & closed)) state.wake->signal();
    }

    Logger::Logger(Sink selected, std::size_t size, Settings options)
        : sink_(std::move(selected)), settings_(options), count_(size),
          active_queues_(static_cast<bool>(sink_) || options.ring_capacity != 0),
          owned_producers_{}, producers_{},
          finished_(!active_queues_) {}

    auto Logger::get_or_create_producer(this Logger const& self, std::size_t index) noexcept -> ProducerState* {
        if (!self.active_queues_ || index >= self.count_) return nullptr;
        if (auto* existing = self.producers_[index].load(std::memory_order_acquire)) return existing;
        std::lock_guard lock(self.producer_mutex_);
        if (auto* existing = self.producers_[index].load(std::memory_order_relaxed)) return existing;
        try {
            auto created = std::make_unique<ProducerState>();
            created->wake = &self.wake_;
            if (self.stopping_.load(std::memory_order_acquire))
                created->gate.store(closed, std::memory_order_relaxed);
            auto* raw = created.get();
            self.owned_producers_[index] = std::move(created);
            self.producers_[index].store(raw, std::memory_order_release);
            return raw;
        } catch (...) {
            return nullptr;
        }
    }

    auto Logger::diagnostics(this Logger const& self) noexcept -> Diagnostics {
        Diagnostics result;
        result.producer_count = self.count_;
        result.sink_errors = self.sink_errors_.load(std::memory_order_relaxed);
        auto last = self.last_success_ns_.load(std::memory_order_relaxed);
        if (last != 0) result.last_success_ns = last;
        if (!self.active_queues_) return result;
        for (std::size_t index = 0; index < self.count_; ++index) {
            auto* producer = self.producers_[index].load(std::memory_order_acquire);
            if (!producer) continue;
            result.undrained += producer->outstanding.load(std::memory_order_relaxed);
            result.queue_high_water[index] = producer->high_water.load(std::memory_order_relaxed);
            for (std::size_t domain = 0; domain < domain_count; ++domain)
                for (std::size_t level = 0; level < level_count; ++level)
                    result.dropped[domain][level] += producer->dropped[domain][level].load(std::memory_order_relaxed);
        }
        return result;
    }

    auto Logger::emit(this Logger& self, std::span<SinkRecord const> lines) noexcept -> void {
        if (!self.sink_) return;
        if (write_batch(self.sink_, lines)) {
            auto now = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch());
            self.last_success_ns_.store(now.count(), std::memory_order_relaxed);
        } else {
            self.sink_errors_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    auto Logger::record_ring(this Logger& self, LogSlot const& slot) -> void {
        if (!self.settings_.ring_capacity || slot.level < get_ring_level()) return;
        std::lock_guard lock(self.ring_mutex_);
        while (self.ring_.size() >= self.settings_.ring_capacity) {
            self.ring_.pop_front();
            ++self.evicted_;
        }
        self.ring_.push_back(LogRingEntry{
            .seq = ++self.next_seq_,
            .wall_epoch_ns = slot.wall_epoch_ns,
            .monotonic_ns = slot.monotonic_ns,
            .level = slot.level,
            .domain = slot.domain,
            .event_code = slot.event_code,
            .context = slot.context,
            .message = std::string(slot.message.data(), slot.message_size),
        });
    }

    auto Logger::report_drops(this Logger& self) -> void {
        auto counts = self.diagnostics().dropped;
        std::array<std::array<char, line_capacity>, domain_count> bytes;
        std::array<SinkRecord, domain_count> lines;
        std::size_t used = 0;
        for (std::size_t domain = 0; domain < domain_count; ++domain) {
            if (counts[domain] == self.reported_[domain]) continue;
            LogSlot slot;
            stamp(slot);
            slot.level = Level::warn;
            slot.domain = static_cast<Domain>(domain);
            slot.event_code = dropped_event_code;
            auto out = std::format_to(slot.message.data(), "dropped");
            for (std::size_t level = 0; level < level_count; ++level) {
                auto delta = counts[domain][level] - self.reported_[domain][level];
                if (delta != 0) out = std::format_to(out, " {}={}", name(static_cast<Level>(level)), delta);
            }
            slot.message_size = static_cast<std::uint16_t>(out - slot.message.data());
            lines[used] = {encode_line(slot, self.settings_.output, bytes[used]), slot.level, slot.domain, slot.event_code, slot.context};
            ++used;
        }
        self.reported_ = counts;
        if (used != 0) self.emit(std::span(lines).first(used));
    }

    auto Logger::take_batch(this Logger& self, QueueLimits& remaining) -> bool {
        std::array<std::array<char, line_capacity>, batch_capacity> bytes;
        std::array<SinkRecord, batch_capacity> lines;
        std::array<ProducerState*, batch_capacity> owners;
        std::size_t taken = 0;
        std::size_t used = 0;
        std::size_t empty = 0;
        auto n = self.active_queues_ ? self.count_ : 0;
        while (taken < batch_capacity && empty < n) {
            auto index = self.next_producer_;
            self.next_producer_ = (index + 1) % n;
            auto* producer = self.producers_[index].load(std::memory_order_acquire);
            if (!producer || remaining[index] == 0) {
                ++empty;
                continue;
            }
            empty = 0;
            auto const& slot = producer->slots[producer->queue.front()];
            self.record_ring(slot);
            if (self.sink_ && enabled(slot.domain, slot.level)) {
                lines[used] = {encode_line(slot, self.settings_.output, bytes[used]), slot.level, slot.domain, slot.event_code, slot.context};
                ++used;
            }
            owners[taken++] = producer;
            producer->queue.consume();
            --remaining[index];
        }
        if (taken == 0) return false;
        if (used != 0) self.emit(std::span(lines).first(used));
        for (auto* producer : std::span(owners).first(taken))
            producer->outstanding.fetch_sub(1, std::memory_order_relaxed);
        return true;
    }

    auto Logger::limits(this Logger const& self) noexcept -> QueueLimits {
        QueueLimits result{};
        if (!self.active_queues_) return result;
        for (std::size_t index = 0; index < self.count_; ++index)
            if (auto* producer = self.producers_[index].load(std::memory_order_acquire))
                result[index] = producer->queue.readable();
        return result;
    }

    auto Logger::settled(this Logger const& self) noexcept -> bool {
        if (!self.active_queues_) return true;
        for (std::size_t index = 0; index < self.count_; ++index) {
            auto* producer = self.producers_[index].load(std::memory_order_acquire);
            if (!producer) continue;
            if ((producer->gate.load(std::memory_order_acquire) & active) ||
                producer->outstanding.load(std::memory_order_relaxed) != 0) return false;
        }
        return true;
    }

    auto Logger::run(this Logger& self) -> void {
        auto next_report = Clock::now() + report_interval;
        for (;;) {
            {
                std::unique_lock lock(self.control_);
                if (self.reopen_requested_ && !self.reopen_result_) {
                    lock.unlock();
                    auto remaining = self.limits();
                    while (self.take_batch(remaining)) {}
                    auto result = reopen_sink(self.sink_);
                    if (!result) self.sink_errors_.fetch_add(1, std::memory_order_relaxed);
                    lock.lock();
                    self.reopen_result_ = result;
                    self.changed_.notify_all();
                }
            }
            auto remaining = self.limits();
            auto wrote = self.take_batch(remaining);
            if (self.stopping_.load(std::memory_order_acquire) && self.settled()) break;
            auto now = Clock::now();
            if (now >= next_report) {
                self.report_drops();
                next_report = now + report_interval;
            }
            if (!wrote) self.wake_.wait(next_report);
        }
        self.report_drops();
        std::lock_guard lock(self.control_);
        self.finished_ = true;
        self.changed_.notify_all();
    }

    auto Logger::stop(this Logger& self) noexcept -> void {
        {
            std::lock_guard lock(self.producer_mutex_);
            self.stopping_.store(true, std::memory_order_release);
            for (std::size_t index = 0; index < self.count_; ++index)
                if (auto* producer = self.producers_[index].load(std::memory_order_acquire))
                    producer->gate.fetch_or(closed, std::memory_order_release);
        }
        self.wake_.signal();
    }

    auto Logger::start(Sink sink, std::size_t producers, Settings settings)
        -> std::expected<std::unique_ptr<Logger>, std::error_code> {
        if (producers == 0 || producers > max_producers)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto logger = std::unique_ptr<Logger>(new Logger(std::move(sink), producers, settings));
        if (logger->active_queues_) {
            try { logger->writer_ = std::thread([ptr = logger.get()] { ptr->run(); }); }
            catch (std::system_error const& error) { return std::unexpected(error.code()); }
        }
        return logger;
    }

    Logger::~Logger() {
        if (writer_.joinable()) {
            stop();
            writer_.join();
        }
    }

    auto Logger::producer(this Logger const& self, std::size_t index) noexcept -> std::optional<Producer> {
        if (index >= self.count_) return std::nullopt;
        if (!self.active_queues_) return Producer(nullptr, self.settings_.privacy);
        auto* state = self.get_or_create_producer(index);
        if (!state) return std::nullopt;
        return Producer(state, self.settings_.privacy);
    }

    auto Logger::reopen(this Logger& self) -> SinkResult {
        if (!self.active_queues_) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        std::unique_lock lock(self.control_);
        if (self.stopping_.load(std::memory_order_acquire))
            return std::unexpected(std::make_error_code(std::errc::operation_canceled));
        if (self.reopen_requested_)
            return std::unexpected(std::make_error_code(std::errc::device_or_resource_busy));
        self.reopen_requested_ = true;
        self.wake_.signal();
        self.changed_.wait(lock, [&self] { return self.reopen_result_.has_value() || self.finished_; });
        auto result = self.reopen_result_.value_or(
            std::unexpected(std::make_error_code(std::errc::operation_canceled)));
        self.reopen_result_.reset();
        self.reopen_requested_ = false;
        return result;
    }

    auto Logger::drain(this Logger& self, Clock::time_point deadline) -> DrainResult {
        std::unique_lock lock(self.control_);
        if (!self.finished_) self.stop();
        auto completed = self.changed_.wait_until(lock, deadline, [&self] { return self.finished_; });
        return {completed, self.diagnostics()};
    }

    auto Logger::snapshot_logs(this Logger const& self, LogRingQuery const& query) -> LogRingSnapshot {
        LogRingSnapshot out{};
        std::lock_guard lock(self.ring_mutex_);
        out.latest_seq = self.next_seq_;
        out.evicted = self.evicted_;
        if (self.ring_.empty() || query.since_seq >= out.latest_seq) return out;
        auto cap = std::min<std::size_t>(query.limit ? query.limit : 256, 2048);
        auto contains_ci = [](std::string_view haystack, std::string_view needle) {
            if (needle.empty()) return true;
            auto it = std::ranges::search(haystack, needle, [](char a, char b) {
                return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
            });
            return !it.empty();
        };
        auto first = self.ring_.begin();
        if (query.since_seq >= first->seq)
            first = std::ranges::upper_bound(self.ring_, query.since_seq, {}, &LogRingEntry::seq);
        auto last = self.ring_.end();
        if (!query.min_level && !query.domain && query.search.empty()) {
            auto n = std::min(last - first, static_cast<std::ptrdiff_t>(cap));
            if (query.tail) first = last - n;
            else last = first + n;
            out.entries.assign(first, last);
            return out;
        }
        while (first != last && out.entries.size() < cap) {
            auto const& entry = query.tail ? *--last : *first++;
            if (query.min_level && entry.level < *query.min_level) continue;
            if (query.domain && entry.domain != *query.domain) continue;
            if (!query.search.empty() && !contains_ci(entry.message, query.search) &&
                !contains_ci(name(entry.domain), query.search)) continue;
            out.entries.push_back(entry);
        }
        if (query.tail) std::ranges::reverse(out.entries);
        return out;
    }

    auto Logger::clear_ring(this Logger& self) -> void {
        std::lock_guard lock(self.ring_mutex_);
        self.ring_.clear();
    }
}
