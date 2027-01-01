module relay.quic_application_host;
import std;
import relay;
import relay.quic_application_listener;
import relay.quic_worker;
import platform.socket_options;
import platform.worker_affinity;
import capy;
import corosio;

namespace relay::quic_app {
    Host::Worker::Worker(Host& owner, std::size_t index, std::size_t count)
        : host(owner), listener(routing, owner.profile_, wake->event()) {
        routing.inherit_routing(owner.parent_, index, count);
        attach_wake();
    }
    Host::Worker::~Worker() {
        routing.set_traffic_close_wake(nullptr, nullptr);
        close_wake();
        listener.stop();
        routing.stop();
    }
    auto Host::record(char const* reason) noexcept -> void {
        char const* empty = nullptr;
        failure_.compare_exchange_strong(empty, reason, std::memory_order_release);
    }
    auto Host::failure() const -> std::optional<std::string> {
        if (auto* text = failure_.load(std::memory_order_acquire)) return std::string(text);
        return {};
    }
    auto Host::loop(Worker& worker) noexcept -> void {
        worker.run_loop();
        worker.routing.stop();
        worker.listener.drain();
    }
    Host::~Host() { stop(); }

    auto Host::start(corosio::endpoint local, unsigned count) -> std::expected<std::uint16_t, std::string> {
        if (!workers_.empty() || !count || count > 256 || !profile_.binding ||
            (!profile_.credential && !profile_.current)) return std::unexpected("invalid QUIC listener");
        if (count > 1 && !platform::supports_reuse_port()) count = 1;
        if (count > 1 && !profile_.binding->masks.empty())
            return std::unexpected("QUIC UDP masks require a single listener worker");
        auto prepared = parent_.prepare_routing(count, true);
        if (!prepared) return std::unexpected(prepared.error().message());
        stopping_.store(false, std::memory_order_release);
        failure_.store(nullptr, std::memory_order_release);
        std::uint16_t bound = local.port();
        try {
            for (unsigned i = 0; i < count; ++i) {
                auto worker = std::make_unique<Worker>(*this, i, count);
                auto activated = worker->routing.activate_context();
                if (!activated) { worker.reset(); stop(); return std::unexpected(activated.error().message()); }
                auto result = worker->listener.prepare(corosio::endpoint(local, bound), i, count);
                if (!result) { worker.reset(); stop(); return std::unexpected(result.error()); }
                bound = *result;
                workers_.push_back(std::move(worker));
            }
            for (auto& worker : workers_) worker->listener.start();
            for (std::size_t i = 0; i < workers_.size(); ++i) {
                threads_.emplace_back([this, ptr = workers_[i].get(), i, count] {
                    platform::apply_worker_affinity(i, count);
                    loop(*ptr);
                });
            }
        } catch (std::exception const& e) {
            stop();
            return std::unexpected(e.what());
        }
        return bound;
    }

    auto Host::queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool {
        std::lock_guard lock(probes_);
        if (stopping_.load(std::memory_order_acquire) || !healthy()) return false;
        for (auto& worker : workers_) if (worker->try_queue_probe(probe)) return true;
        return false;
    }

    auto Host::stop() noexcept -> void {
        if (stopping_.exchange(true, std::memory_order_acq_rel)) return;
        {
            std::lock_guard guard(probes_);
            for (auto& worker : workers_) worker->post_wake();
        }
        for (auto& thread : threads_) if (thread.joinable()) thread.join();
        for (auto i = threads_.size(); i < workers_.size(); ++i) loop(*workers_[i]);
        threads_.clear();
        { std::lock_guard guard(probes_); workers_.clear(); }
        parent_.stop();
    }
}
