import std;
import snell.record;
import snell.packet;
import snell.async_record;
import snell.client_start;
import snell.client_pool;
import corosio;

namespace io = ::corosio;
using namespace std::chrono_literals;

namespace {
    auto test_pool_generation(io::io_context& ctx) -> bool {
        struct Node {
            bool stopped = false;
            auto stopping() const noexcept -> bool { return stopped; }
            auto reusable() const noexcept -> bool { return !stopped; }
            auto cancel() noexcept -> void { stopped = true; }
        };
        snell::ClientPool<Node> pool(ctx, 1, 180s);
        auto make = [] { return std::make_shared<Node>(); };
        auto active = pool.take(make);
        auto idle = pool.take(make);
        auto old = active->hold();
        auto cached = idle->hold();
        auto extra = pool.take(make);
        auto overflow = extra->hold();
        idle.reset();
        extra.reset();
        if (!overflow->stopped || cached->stopped) return false;
        pool.reset_network();
        if (old->stopped || !cached->stopped) return false;
        auto moved = std::move(*active);
        {
            auto draining = std::move(moved);
            if (draining.hold() != old) return false;
        }
        if (!old->stopped || !pool.drained()) return false;
        auto current = pool.take(make);
        auto next = current->hold();
        pool.reap(std::chrono::steady_clock::time_point::max());
        current.reset();
        auto reused = pool.take(make);
        if (reused->hold() != next || next == old || next->stopped) return false;
        reused.reset();
        pool.reap(std::chrono::steady_clock::now() + 180s);
        return next->stopped;
    }

    auto test_pool_release(io::io_context& ctx) -> bool {
        struct Node {
            bool stopped = false;
            std::function<void()> on_stop;
            auto stopping() const noexcept -> bool { return stopped; }
            auto reusable() const noexcept -> bool { return false; }
            auto cancel() noexcept -> void {
                if (std::exchange(stopped, true)) std::terminate();
                if (on_stop) on_stop();
            }
        };
        using Pool = snell::ClientPool<Node>;
        Pool pool(ctx, 10, 180s);
        auto make = [] { return std::make_shared<Node>(); };
        auto first = pool.take(make);
        auto middle = pool.take(make);
        auto last = pool.take(make);
        if (!first || !middle || !last) return false;
        std::optional<Pool::Lease> moved(std::move(*middle));
        auto node = last->hold();
        node->on_stop = [&] { last.reset(); moved.reset(); };
        pool.stop();
        if (last || moved || !node->stopped || !first->node().stopping() || pool.drained()) return false;
        std::optional<Pool::Lease> detached(std::move(*first));
        detached.reset();
        return pool.drained() && !pool.take(make);
    }

    auto test_reply_buffer() -> bool {
        snell::Bytes record{0, 0xaa, 0xbb, 0xcc};
        auto const* payload = record.data() + 1;
        auto parsed = snell::parse_reply(std::move(record));
        if (!parsed || parsed->view().data() != payload) return false;
        std::array<std::uint8_t, 2> output{};
        if (parsed->read(output) != 2 || output[0] != 0xaa || output[1] != 0xbb) return false;
        auto moved = std::move(*parsed);
        if (moved.view().data() != payload + 2 || moved.read(output) != 1 ||
            output.front() != 0xcc || !moved.empty() || moved.read(output) != 0) return false;
        auto ack = snell::parse_reply(snell::Bytes{0});
        auto malformed = snell::parse_reply(snell::Bytes{2, 9, 1});
        if (!ack || !ack->empty() || malformed) return false;
        auto const* error = std::get_if<snell::IoError>(&malformed.error());
        return error && *error == snell::IoError::record;
    }

    auto test_records() -> bool {
        if (!snell::filter_codec() || !test_reply_buffer()) return false;
        {
            snell::Bytes payload(65535 - 9, 0x7c), wire;
            std::array<std::uint8_t, 4> ip{127,0,0,1};
            snell::Packet p{{snell::AddressKind::ipv4, ip, 53}, payload};
            if (snell::encode_packet(wire, p, true) ||
                !snell::encode_packet(wire, p, true, 65535) || wire.size() != 65535) return false;
            auto* start = wire.data();
            auto packet = snell::parse_packet(std::move(wire), true, 65535);
            if (!packet) return false;
            auto moved = std::move(*packet);
            if (moved.record.data() != start || moved.payload.data() != start + 9 ||
                !std::ranges::equal(moved.payload, payload)) return false;
            payload.push_back(1);
            p.payload = payload;
            if (snell::encode_packet(wire, p, true, 65535)) return false;
        }
        snell::RecordState state;
        std::array<std::uint8_t, 7> head{4, 0, 0, 0, 8, 0, 0};
        if (!state.read(snell::Framing::shaped, head.data()) || state.body_size() != 8 || state.resume() ||
            state.finish(7) || !state.pending() || !state.finish(8) || !state.resume() ||
            !state.ready() || state.sequence() != 1) return false;
        if (state.read(snell::Framing::unshaped, head.data()) || state.resume() || state.ready()) return false;
        return true;
    }
}

int main() {
    auto ctx = io::make_io_context(false);
    if (!test_records() || !test_pool_generation(ctx) || !test_pool_release(ctx)) return 1;
    std::println("Snell records, idle limits, network generations and reentrant lease release passed");
}
