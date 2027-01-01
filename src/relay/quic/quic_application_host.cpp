module relay.quic_application_host;
import std;
import relay;
import relay.quic_application_listener;
import relay.quic_listener_workers;
import platform.socket_options;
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
    auto Host::failure() const -> std::optional<std::string> { return workers_.failure(); }
    Host::~Host() { stop(); }

    auto Host::start(corosio::endpoint local, unsigned count) -> std::expected<std::uint16_t, std::string> {
        if (!profile_.binding || (!profile_.credential && !profile_.current))
            return std::unexpected("invalid QUIC listener");
        if (count > 1 && !platform::supports_reuse_port()) count = 1;
        if (count > 1 && !profile_.binding->masks.empty())
            return std::unexpected("QUIC UDP masks require a single listener worker");
        return workers_.start(parent_, local, count, [this](unsigned index, unsigned count) -> std::unique_ptr<QuicWorker> {
            return std::make_unique<Worker>(*this, index, count);
        });
    }

    auto Host::queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool {
        return workers_.queue_outbound_probe(probe);
    }

    auto Host::stop() noexcept -> void {
        workers_.stop();
        parent_.stop();
    }
}
