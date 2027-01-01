#pragma once

namespace qa = relay::quic_app;
namespace quic_test {
    using Time = qa::Clock::time_point;

    inline auto application(bool server,std::string_view uuid,std::string_view pass,std::string_view fields = {})
        -> config::PluginSpec {
        auto tuic = !uuid.empty();
        auto authentication = server
            ? std::format(R"(user "u1" password-file="{}")",pass)
            : std::format(R"(password-file "{}")",pass);
        if (tuic) authentication += server ? std::format(R"( uuid-file="{}")",uuid)
                                           : std::format(R"(; uuid-file "{}")",uuid);
        auto block = config::PluginSpec::parse_options(
            std::format("authentication {{ {}; }}\n{}\n",authentication,fields));
        if (!block) throw std::runtime_error(block.error());
        return {.library=tuic ? "builtin:tuic" : "builtin:hysteria2",.structured_options=std::move(*block)};
    }

    inline auto outbound(std::string_view ca,std::string_view uuid,std::string_view pass,
                         config::TlsFingerprint fingerprint = config::TlsFingerprint::native,
                         std::string_view fields = {},std::string_view name = "localhost",std::uint16_t port = 443)
        -> config::QuicAppOutbound {
        return {.host="127.0.0.1",.port=port,.server_name=std::string(name),.ca_file=std::string(ca),
                .fingerprint=fingerprint,.plugin=application(false,uuid,pass,fields)};
    }

    inline auto client_profile(std::string_view ca,std::string_view uuid,std::string_view pass,
                               config::TlsFingerprint fingerprint = config::TlsFingerprint::native,
                               std::string_view fields = {},std::string_view name = "localhost") {
        return qa::ClientProfile::load(outbound(ca,uuid,pass,fingerprint,fields,name));
    }

    inline auto server_profile(std::string_view uuid,std::string_view pass, std::string_view fields = {})
        -> std::unique_ptr<qa::ServerProfile> {
        auto binding = qa::Binding::load(application(true,uuid,pass,fields),true,nullptr);
        if (!binding) throw std::runtime_error(binding.error());
        auto result = std::make_unique<qa::ServerProfile>();
        result->binding = std::move(*binding);
        using P = relay::TrafficProtocol;
        result->labels = uuid.empty() ? qa::TrafficLabels{P::hysteria2,P::hysteria2_udp}
                                      : qa::TrafficLabels{P::tuic,P::tuic_udp};
        return result;
    }
    inline auto server_profile(tls::ServerCredential const& credential,std::string_view uuid,
                               std::string_view pass,std::string_view fields = {}) -> std::unique_ptr<qa::ServerProfile> {
        auto result = server_profile(uuid,pass,fields);
        auto copy = credential.clone();
        if (!copy) throw std::runtime_error("cannot clone QUIC test credential");
        result->credential = std::move(*copy);
        return result;
    }

    inline auto start(qa::Client& client,corosio::endpoint peer) {
        return client.start(peer,nullptr,nullptr,qa::Clock::now() + std::chrono::seconds(10),nullptr);
    }
    struct Finish {
        qa::Client& client;
        ~Finish() { client.finish(); client.joined(); }
    };

    inline auto loopback(std::uint16_t port,bool ipv6 = false) -> nx_destination {
        nx_destination target{.network=NX_UDP,.port=port};
        if (ipv6) {
            target.family = 6;
            target.length = 16;
            target.host[15] = 1;
        } else {
            target.family = target.length = 4;
            target.host[0] = 127;
            target.host[3] = 1;
        }
        return target;
    }
    inline auto tcp(qa::Client& client,nx_destination target,Time deadline = qa::Clock::now() + std::chrono::seconds(10))
        -> std::expected<std::unique_ptr<qa::TcpChannel>,int> {
        target.network = NX_TCP;
        auto opened = client.open(target);
        if (!opened) return std::unexpected(opened.error());
        if (!opened->channel) return std::unexpected(NX_QUIC_ERROR);
        return std::make_unique<qa::TcpChannel>(client.application(),client.driver().changed(),*opened->channel,deadline);
    }
    inline auto udp(qa::Client& client) -> std::expected<nx_quic_flow,int> {
        auto opened = client.open({.network=NX_UDP});
        if (!opened) return std::unexpected(opened.error());
        if (opened->channel || !opened->flow.generation) return std::unexpected(NX_QUIC_ERROR);
        return opened->flow;
    }
    inline auto try_send(qa::Client& client,nx_quic_flow flow,nx_destination const& target,qa::Bytes payload) -> int {
        qa::Gateway::PacketLease lease(client.application(),flow);
        return lease.send(target,payload);
    }
    inline auto send(qa::Client& client,nx_quic_flow flow,nx_destination target,qa::Bytes payload,Time deadline)
        -> capy::task<bool> {
        qa::Gateway::PacketLease lease(client.application(),flow);
        auto& event = client.driver().changed();
        while (client.active(flow) && qa::Clock::now() < deadline) {
            auto rc = lease.send(target,payload);
            if (rc == NX_QUIC_OK) co_return true;
            if (rc != NX_QUIC_PENDING && rc != NX_QUIC_BLOCKED) co_return false;
            event.clear();
            auto [ec] = co_await corosio::timeout(event.wait(),deadline);
            if (ec) co_return false;
        }
        co_return false;
    }
    inline auto receive(qa::Client& client,nx_quic_flow flow,Time deadline)
        -> capy::task<std::optional<qa::Client::Packet>> {
        auto& event = client.driver().changed();
        while (client.active(flow) && qa::Clock::now() < deadline) {
            if (auto* packet = client.packet(flow)) {
                auto copy = *packet;
                client.consume(flow);
                co_return copy;
            }
            event.clear();
            auto [ec] = co_await corosio::timeout(event.wait(),deadline);
            if (ec) break;
        }
        co_return std::nullopt;
    }

    // Install one observer for the lifetime of an exclusive test profile.
    // Forward every callback to the real plugin, including rejection and
    // retransmission. Tests can read the counters from a listener thread.
    class Signals {
        qa::Binding& binding_;
        nx_quic_application_v1 const* original_;
        nx_quic_application_v1 observed_;
        static inline Signals* active_{};
    public:
        std::atomic<unsigned> offered{}, accepted{}, rejected{}, handshake{}, authenticated{};
        explicit Signals(qa::Binding const& b)
            : binding_(const_cast<qa::Binding&>(b)), original_(b.application), observed_(*original_) {
            if (active_) throw std::runtime_error("overlapping QUIC signal observers");
            active_ = this;
            observed_.signal = [](void* app,std::uint32_t kind,std::uint64_t now,std::uint64_t value) -> int {
                auto& self = *active_;
                auto rc = self.original_->signal(app,kind,now,value);
                if (rc) return rc;
                if (kind == NX_QUIC_HANDSHAKE_DONE) ++self.handshake;
                if (kind == NX_QUIC_EARLY_OFFER) ++self.offered;
                if (kind == NX_QUIC_EARLY_ACCEPT) ++self.accepted;
                if (kind == NX_QUIC_EARLY_REJECT) ++self.rejected;
                return rc;
            };
            observed_.data = [](void* app,nx_quic_stream* stream,std::uint64_t offset,nx_quic_bytes bytes,
                                std::uint32_t flags,std::size_t* credit) -> int {
                auto& self = *active_;
                auto rc = self.original_->data(app,stream,offset,bytes,flags,credit);
                if (!rc && (flags & NX_QUIC_UNIDIRECTIONAL) && !offset &&
                    bytes.size == 50 && bytes.data[0] == 5 && bytes.data[1] == 0) ++self.authenticated;
                return rc;
            };
            binding_.application = &observed_;
        }
        Signals(Signals const&) = delete;
        auto operator=(Signals const&) -> Signals& = delete;
        ~Signals() { binding_.application = original_; active_ = nullptr; }
    };
}
namespace qt = quic_test;
