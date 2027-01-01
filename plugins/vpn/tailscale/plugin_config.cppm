module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.tailscale.config;
import std;
import plugin.tailscale.cert_client;
import plugin.tailscale.control;
import plugin.tailscale.control_key_fetch;
import plugin.tailscale.control_messages;
import plugin.tailscale.derp;
import plugin.tailscale.device;
import plugin.tailscale.dns_transport;
import plugin.tailscale.map_session;
import plugin.tailscale.services;
import plugin.tailscale.snapshot;

export namespace tailscale {
    inline constexpr std::size_t control_slot=0, relay_slot=1, probe_slot=2, channel_count=3;
    inline constexpr std::uint64_t second=1'000'000'000;
    inline constexpr std::uint64_t never=std::numeric_limits<std::uint64_t>::max();
    inline auto text(std::string_view s) noexcept -> nx_option_text { return {s.data(),s.size()}; }
    inline auto view(nx_option_text s) noexcept -> std::string_view {
        return s.size ? std::string_view(s.data,s.size) : std::string_view{};
    }
    inline auto bytes(std::string_view s) noexcept -> Bytes { return {reinterpret_cast<std::uint8_t const*>(s.data()),s.size()}; }
    inline auto point(std::uint64_t ns) noexcept -> Clock::time_point {
        return Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(ns)));
    }
    inline auto address(std::string_view name,std::uint16_t port) noexcept -> std::optional<SocketAddress> {
        auto ip=ParseScope::parse_ip(name);
        if (!ip) return {};
        return SocketAddress{static_cast<std::uint8_t>(ip->size==4 ? 4 : 6),ip->bytes,port};
    }
    inline auto parse_key(std::string_view hex) noexcept -> std::optional<Key> {
        if (hex.starts_with("mkey:")) hex.remove_prefix(5);
        if (hex.size()!=64) return {};
        Key result;
        for (auto& b:result) {
            auto a=nibble(hex[0]),d=nibble(hex[1]);
            if (a<0 || d<0) return {};
            b=static_cast<std::uint8_t>(a*16+d);
            hex.remove_prefix(2);
        }
        if (std::ranges::all_of(result,[](auto b){return !b;})) return {};
        return result;
    }
    struct RelayConfig {
        std::string authority,server_name,host;
        std::uint16_t region{},port=443;
        std::optional<SocketAddress> server;
        std::optional<Key> pin;
    };
    struct Identity {
        control::MachinePrivate machine;
        crypto::X25519Private device;
        control::NodePublic node;
        std::string platform;
        std::vector<std::uint8_t> enrollment;
        Identity(control::MachinePrivate m,crypto::X25519Private d,control::NodePublic n,
                 nx_mesh_identity const& id) : machine(std::move(m)),device(std::move(d)),node(n),platform(view(id.platform)) {
            if (id.enrollment.size) enrollment.assign(id.enrollment.data,id.enrollment.data+id.enrollment.size);
        }
        Identity(Identity const&)=delete;
        auto operator=(Identity const&) -> Identity& = delete;
        ~Identity() { crypto::cleanse(enrollment); }
    };

    struct DnsRequest {
        std::string domain,value;
        std::uint64_t deadline;
        nx_mesh_done done;
        void* context;

        auto finish(this DnsRequest& self,int result,unsigned http_status=0) -> void {
            if (auto fn=std::exchange(self.done,nullptr)) fn(self.context,result,http_status);
        }
    };
    class DnsQueue {
        std::mutex mutex_;
        std::deque<DnsRequest> pending_;
        nx_mesh_host_v1 const* host_{};
        void* context_{};
    public:
        auto admit(this DnsQueue& self,nx_mesh_host_v1 const& host,void* context) -> void {
            std::lock_guard lock(self.mutex_);
            self.host_=&host;
            self.context_=context;
        }
        auto submit(this DnsQueue& self,DnsRequest request) -> int {
            std::lock_guard lock(self.mutex_);
            if (!self.host_ || self.pending_.size()>=32) return -1;
            self.pending_.push_back(std::move(request));
            self.host_->signal(self.context_,control_slot);
            return 0;
        }
        auto next(this DnsQueue& self) -> std::optional<DnsRequest> {
            std::lock_guard lock(self.mutex_);
            if (self.pending_.empty()) return {};
            auto request=std::move(self.pending_.front());
            self.pending_.pop_front();
            return request;
        }
        auto drain(this DnsQueue& self) -> void {
            std::unique_lock lock(self.mutex_);
            self.host_=nullptr;
            self.context_=nullptr;
            if (self.pending_.empty()) return;
            auto requests=std::move(self.pending_);
            self.pending_.clear();
            lock.unlock();
            for (auto& request:requests) request.finish(NX_MESH_DISCONNECTED);
        }
    };

    struct Config {
        Services services;
        std::uint32_t flags;
        std::string name,host,server_name,stun_host;
        std::uint16_t stun_port{};
        std::uint16_t port{};
        control_key_fetch::ParsedControlUrl url;
        DeviceOptions device;
        mutable PathSnapshot paths;
        bool ephemeral=false,fixed=false;
        std::optional<control::ControlPublic> pin;
        std::vector<RelayConfig> relays;
        std::optional<Identity> identity;

        // Management readers and the packet executor share this snapshot
        // through the lifetime of the configuration. The worker withdraws
        // the snapshot before the host can release its final alias.
        mutable std::mutex mutex;
        std::vector<Key> known;
        std::string login;
        bool needs_login=false;
        // An identity can be rebound after a generation drains, never
        // concurrently by two workers. The configuration survives both.
        std::atomic_flag in_use{};
        std::atomic<bool> connected=false;
        std::atomic<std::uint16_t> region=0;
        dns_transport::TailscaleDnsEngine dns;
        cert_client::CertCoordinator cert;
        DnsQueue requests;

        explicit Config(Services s,std::uint32_t f) : services(s),flags(f) {}
        [[nodiscard]] auto read(nx_options_v1 const&) -> bool;
        [[nodiscard]] auto identify(nx_mesh_identity const&) -> bool;
        auto publish(map_session::State const&) -> bool;
        auto withdraw() -> bool;
        auto login_required(this Config& self,bool required,std::string url) -> void {
            std::lock_guard lock(self.mutex);
            self.needs_login=required;
            self.login=required ? std::move(url) : std::string{};
        }
    };
}
