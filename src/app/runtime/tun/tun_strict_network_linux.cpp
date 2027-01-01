module cli.tun_strict_network;
import std;
import packet.tun_network;
import packet.tun_network_types;
import packet.tun_default_policy;
import platform.nftables;
#ifdef NEXUS_TUN_HOST_DNS
import cli.tun_resolved;
#endif

namespace cli::tun_enabled {
    namespace {
        using Clock = std::chrono::steady_clock;
        using namespace std::chrono_literals;

        struct NftStorage {
            std::vector<platform::nftables::Prefix> excluded, included, protected_list, local_destinations;
            std::vector<platform::nftables::UidRange> inc_uids, exc_uids;
            platform::nftables::Redirect options{};
        };

        auto build_nft_redirect(StrictTunRequest const& hdr, std::span<packet::TunAddress const> excludes,
            std::span<packet::TunAddress const> includes, std::span<packet::TunAddress const> local_dests) -> NftStorage {
            NftStorage st;
            auto to_pfx=[](std::span<packet::TunAddress const> in) {
                std::vector<platform::nftables::Prefix> out;
                out.reserve(in.size());
                for (auto const& a : in) out.push_back({a.family,a.prefix,a.bytes});
                return out;
            };
            st.excluded=to_pfx(excludes);
            st.included=to_pfx(includes);
            st.protected_list=to_pfx(std::span(hdr.redirect.protected_destinations).first(hdr.redirect.protected_count));
            st.local_destinations=to_pfx(local_dests);
            for (auto const& u : std::span(hdr.redirect.include_uids).first(hdr.redirect.include_uid_count))
                st.inc_uids.push_back({u.min,u.max});
            for (auto const& u : std::span(hdr.redirect.exclude_uids).first(hdr.redirect.exclude_uid_count))
                st.exc_uids.push_back({u.min,u.max});
            auto& o=st.options;
            o.fib_local=hdr.redirect.fib_local;
            o.port=hdr.redirect.port; o.intercept_dns=hdr.redirect.tcp_dns; o.intercept_udp_dns=hdr.redirect.udp_dns;
            o.exclude_mptcp=hdr.redirect.exclude_mptcp; o.socket_mark=hdr.policy.mark;
            o.include_mark=hdr.policy.include_mark; o.exclude_mark=hdr.policy.exclude_mark;
            for (auto const& addr : std::span(hdr.network.addresses).first(hdr.network.address_count)) {
                o.ipv4|=addr.family==4; o.ipv6|=addr.family==6;
            }
            o.excludes=st.excluded; o.includes=st.included;
            o.protected_destinations=st.protected_list; o.local_destinations=st.local_destinations;
            o.input_mark=hdr.redirect.input_mark; o.output_mark=hdr.redirect.output_mark;
            o.reset_mark=hdr.redirect.reset_mark; o.tproxy_mark=hdr.redirect.tproxy_mark;
            o.tproxy_port=hdr.redirect.tproxy_port ? hdr.redirect.tproxy_port : hdr.redirect.port;
            o.include_uids=st.inc_uids; o.exclude_uids=st.exc_uids;
            o.include_interfaces=std::span(hdr.redirect.include_interfaces).first(hdr.redirect.include_if_count);
            o.exclude_interfaces=std::span(hdr.redirect.exclude_interfaces).first(hdr.redirect.exclude_if_count);
            o.include_macs=std::span(hdr.redirect.include_macs).first(hdr.redirect.include_mac_count);
            o.exclude_macs=std::span(hdr.redirect.exclude_macs).first(hdr.redirect.exclude_mac_count);
            return st;
        }
    }

    StrictTunNetwork::~StrictTunNetwork() { (void)stop(); }

    auto StrictTunNetwork::start(packet::TunNetworkLease<>& lease, StrictTunRequest&& request)
        -> std::expected<void, std::string> {
        auto const& redirect = request.redirect;
        if (redirect.include_mac_count > redirect.include_macs.size() ||
            redirect.exclude_mac_count > redirect.exclude_macs.size())
            return std::unexpected("TUN invalid redirect MAC count");
        if (redirect.port) {
            auto fib = platform::nftables::Table::probe_local_fib(Clock::now() + 2s);
            if (!fib) return std::unexpected("TUN auto-redirect FIB probe: " + fib.error().message());
            request.redirect.fib_local = *fib;
        }
        if (!prepare_recovery()) return std::unexpected("TUN strict-route recovery state unavailable");
        auto deadline = Clock::now() + 3s;
        auto installed = policy_.start(lease, request.policy, deadline, deadline + 2s,
                                       request.excludes, redirect, request.includes);
        if (!installed) return std::unexpected(std::format("TUN strict-route installation failed (code={})",
                                                           static_cast<int>(installed.error().code)));
#ifdef NEXUS_TUN_HOST_DNS
        if (!request.dns_stub.empty() && !resolver_.start(lease, request.dns_stub))
            return std::unexpected("TUN host-dns ownership failed");
#endif
        if (redirect.port) {
            auto nft = build_nft_redirect(request, request.excludes, request.includes, policy_.local_destinations());
            if (auto error = firewall_.start(nft.options, Clock::now() + 2s))
                return std::unexpected("TUN auto-redirect NETLINK_NETFILTER: " + error.message());
            // Only redirect needs the previous prefix set for a cross-backend rollback.
            redirect_ = std::make_unique<StrictTunRequest>(std::move(request));
        }
        return {};
    }

    auto StrictTunNetwork::update_routes(std::vector<packet::TunAddress> excludes,
        std::vector<packet::TunAddress> includes) -> std::expected<void, std::string> {
        if (auto ready = poll(false); !ready) return std::unexpected(std::string(ready.error()));
        std::optional<NftStorage> nft;
        if (redirect_) nft.emplace(build_nft_redirect(*redirect_, excludes, includes, policy_.local_destinations()));
        auto apply = [&](auto const& next_excludes, auto const& next_includes) -> std::expected<void, std::string> {
            failed_ = true;
            auto result = policy_.update_routes(next_excludes, next_includes, Clock::now() + 3s);
            // Only a verified commit or rollback can replace the staged recovery record.
            if (!policy_.check()) return std::unexpected("TUN strict-route policy changed");
            if (!recovery_path_.empty() && !save_recovery())
                return std::unexpected("TUN strict-route recovery state unavailable");
            failed_ = false;
            if (!result) return std::unexpected(std::format("TUN policy update failed (code={})",
                                                           static_cast<int>(result.error().code)));
            return {};
        };
        if (auto result = apply(excludes, includes); !result) return result;
        if (!nft) return {};
        // Any exception after applying routes makes the combined policy unverifiable.
        failed_ = true;
        if (auto error = firewall_.replace(nft->options, Clock::now() + 2s)) {
            auto rollback = apply(redirect_->excludes, redirect_->includes);
            failed_ = !rollback || firewall_.dirty();
            return std::unexpected("TUN auto-redirect update failed: " + error.message());
        }
        redirect_->excludes = std::move(excludes);
        redirect_->includes = std::move(includes);
        failed_ = false;
        return {};
    }

    auto StrictTunNetwork::poll(bool incremental) -> std::expected<bool, std::string_view> {
#ifdef NEXUS_TUN_HOST_DNS
        if (auto error = resolver_.error(); !error.empty()) return std::unexpected(error);
#endif
        if (!failed_ && !stopped_) {
            if (auto result = policy_.poll(incremental)) return *result;
        }
        return std::unexpected("TUN strict-route policy changed");
    }

    auto StrictTunNetwork::stop() noexcept -> bool {
        if (std::exchange(stopped_, true)) return !failed_;
        auto clean = !firewall_.stop(Clock::now() + 2s);
#ifdef NEXUS_TUN_HOST_DNS
        if (!resolver_.stop()) clean = false;
#endif
        (void)policy_.stop(Clock::now() + 3s);
        if (!policy_.drained() || !clear_recovery()) clean = false;
        failed_ = !clean;
        return clean;
    }
}
