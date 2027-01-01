module relay.quic_listener_workers;
import std;
import corosio;
import platform.worker_affinity;

namespace relay {
    QuicListenerWorkers::~QuicListenerWorkers() { stop(); }

    auto QuicListenerWorkers::start(Server& parent, corosio::endpoint local, unsigned count, Factory make)
        -> std::expected<std::uint16_t, std::string> {
        if (!stopping() || !count || count > 256) return std::unexpected("invalid QUIC worker start");
        auto prepared = parent.prepare_routing(count, true);
        if (!prepared) return std::unexpected(prepared.error().message());

        auto port = local.port();
        try {
            workers_.reserve(count);
            threads_.reserve(count);
            for (unsigned index = 0; index < count; ++index) {
                auto worker = make(index, count);
                auto active = worker->routing.activate_context();
                if (!active) {
                    stop();
                    workers_.clear();
                    return std::unexpected(active.error().message());
                }
                auto bound = worker->prepare(corosio::endpoint(local, port), index, count);
                if (!bound) {
                    stop();
                    workers_.clear();
                    return std::unexpected(std::move(bound.error()));
                }
                port = *bound;
                workers_.push_back(std::move(worker));
            }
            // Publishing workers before starting their threads also fences
            // initialization for control-plane probes.
            failure_.store(nullptr, std::memory_order_release);
            stopping_.store(false, std::memory_order_release);
            for (auto& worker : workers_) worker->start();
            for (unsigned index = 0; index < count; ++index) {
                threads_.emplace_back([worker = workers_[index].get(), index, count] {
                    platform::apply_worker_affinity(index, count);
                    worker->run_loop();
                });
            }
        } catch (std::exception const& e) {
            stop();
            workers_.clear();
            return std::unexpected(e.what());
        } catch (...) {
            stop();
            workers_.clear();
            return std::unexpected("QUIC worker startup failed");
        }
        return port;
    }

    auto QuicListenerWorkers::queue_outbound_probe(std::shared_ptr<OutboundProbe> const& probe) -> bool {
        std::lock_guard guard(probes_);
        if (stopping() || !healthy()) return false;
        for (auto const& worker : workers_) if (worker->try_queue_probe(probe)) return true;
        return false;
    }

    auto QuicListenerWorkers::record(char const* reason) noexcept -> void {
        char const* empty = nullptr;
        failure_.compare_exchange_strong(empty, reason, std::memory_order_release);
    }

    auto QuicListenerWorkers::failure() const -> std::optional<std::string> {
        if (auto* reason = failure_.load(std::memory_order_acquire)) return std::string(reason);
        return {};
    }

    auto QuicListenerWorkers::stop() noexcept -> void {
        if (stopping_.exchange(true, std::memory_order_acq_rel)) return;
        {
            std::lock_guard guard(probes_);
            for (auto const& worker : workers_) worker->post_wake();
        }
        for (auto& thread : threads_) if (thread.joinable()) thread.join();
        for (auto index = threads_.size(); index < workers_.size(); ++index) workers_[index]->run_loop();
        threads_.clear();
        workers_.clear();
    }
}
