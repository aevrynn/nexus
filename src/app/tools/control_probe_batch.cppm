// Batch policy is local to nxc. Only individual probe tickets cross the control transport.
export module cli.control_probe_batch;
import std;
import capy;
import corosio;
import functional;

export namespace cli::control_detail {
    using ProbeReply = std::expected<std::string, std::pair<int, std::string>>;
    using ProbeExchange = functional::function_ref<capy::task<ProbeReply>(std::span<std::string const>)>;

    auto run_control_job(corosio::io_context& io, capy::task<int> job) -> int {
        int result = 1;
        std::exception_ptr error;
        capy::run_async(io.get_executor(), [&](int code) noexcept { result = code; },
            [&](std::exception_ptr ex) noexcept { error = ex; })(std::move(job));
        io.run();
        if (error) {
            try { std::rethrow_exception(error); }
            catch (std::exception const& e) { std::cerr << "control request failed: " << e.what() << '\n'; }
        }
        return result;
    }
}

namespace cli::control_detail {
    using Clock = std::chrono::steady_clock;

    struct Ticket {
        std::string_view tag;
        std::string id;
        std::string identity;
        Clock::time_point due{}, deadline{};
        std::chrono::milliseconds interval{25};
    };

    // control_name may quote names containing spaces. Keep the entire identity
    // and verify it on each poll so a restarted daemon cannot substitute a tag.
    auto read_probe_state(Ticket& ticket, std::string_view line) -> std::string_view {
        if (line.ends_with('\n')) line.remove_suffix(1);
        if (!line.starts_with("id=") || line.contains('\n')) return {};
        auto end = line.find(" outbound=");
        auto state = line.rfind(" state=");
        if (end == line.npos || state == line.npos || state <= end + 10) return {};
        auto identity = line.substr(0, state);
        if (ticket.id.empty()) {
            auto id = line.substr(3, end - 3);
            std::uint64_t value{};
            auto [last, ec] = std::from_chars(id.data(), id.data() + id.size(), value);
            if (ec != std::errc{} || last != id.data() + id.size() || !value) return {};
            auto rest = identity.substr(end + 10);
            if ((!rest.starts_with(ticket.tag) || !rest.substr(ticket.tag.size()).starts_with(" resolved=")) &&
                !rest.starts_with(std::format("{:?} resolved=", ticket.tag))) return {};
            ticket.id = id;
            ticket.identity = identity;
        } else if (identity != ticket.identity) return {};
        auto status = line.substr(state + 7);
        return status.substr(0, status.find(' '));
    }

    auto probe_batch(std::span<char* const> tags, ProbeExchange request) -> capy::task<int> {
        using namespace std::chrono_literals;
        if (tags.empty() || std::ranges::any_of(tags, [](char const* tag) { return !*tag; })) {
            std::cerr << "probe-batch requires one or more outbound tags\n";
            co_return 2;
        }
        // One control exchange at a time, up to four independent kernel probes.
        // Refill a free slot without waiting for the slowest member of a round.
        std::array<Ticket, 4> active{};
        std::size_t count = 0;
        int result = 0;
        while (!tags.empty() || count) {
            auto now = Clock::now();
            if (count < active.size() && !tags.empty()) {
                auto& next = active[count++];
                next = Ticket{.tag = tags.front(), .due = now, .deadline = now + 3s};
                tags = tags.subspan(1);
            }
            auto& slot = *std::min_element(active.begin(), active.begin() + count,
                [](auto const& a, auto const& b) { return a.due < b.due; });
            if (slot.due > now) {
                auto [ec] = co_await corosio::delay(slot.due);
                if (ec) co_return 1;
                now = Clock::now();
            }
            if (now >= slot.deadline) {
                std::cerr << std::format("probe {:?}: timed out\n", slot.tag);
                co_return 1;
            }
            bool enqueue = slot.id.empty();
            std::array<std::string, 2> command{enqueue ? "probe-outbound" : "probe-result",
                enqueue ? std::string(slot.tag) : slot.id};
            auto reply = co_await request(command);
            now = Clock::now();
            if (!reply) {
                auto message = std::string_view(reply.error().second);
                if (message.ends_with('\n')) message.remove_suffix(1);
                if (enqueue && message == "probe-busy") {
                    slot.due = std::min(slot.deadline, now + 150ms);
                    continue;
                }
                std::cerr << std::format("probe {:?}: {}\n", slot.tag, message);
                if (!enqueue || (message != "unknown-outbound" && message != "cannot-probe-block"))
                    co_return reply.error().first;
                result = 1;
            } else {
                auto state = read_probe_state(slot, *reply);
                if (state == "pending") {
                    // Same budget as the deferred HTTP API: 65s queue/reply + 5s default probe.
                    if (enqueue) slot.deadline = now + 70s;
                    slot.due = std::min(slot.deadline, now + slot.interval);
                    slot.interval = std::min(250ms, slot.interval * 2);
                    continue;
                }
                if (enqueue || (state != "up" && state != "down")) {
                    std::cerr << std::format("probe {:?}: unexpected control reply\n", slot.tag);
                    co_return 1;
                }
                std::cout << *reply;
                if (!reply->ends_with('\n')) std::cout << '\n';
                std::cout.flush();
                if (state == "down") result = 1;
            }
            --count;
            if (&slot != &active[count]) slot = std::move(active[count]);
        }
        co_return result;
    }
}

export namespace cli::control_detail {
    auto run_probe_batch(corosio::io_context& io, std::span<char* const> tags, ProbeExchange request) -> int {
        return run_control_job(io, probe_batch(tags, request));
    }
}
