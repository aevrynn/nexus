module relay;
import std;
import containers.flat_hash_set;
import corosio;
import coro.quitter;
import proxy.v4;
import socks5;
import rules;
import crypto;
import shadowsocks.replay;
import shadowsocks.identity;
import shadowsocks.key;
import shadowsocks.corosio_server;
import shadowsocks.corosio_inbound;
import shadowsocks.corosio_client;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import capy;
import relay.stream_relay;
import uot;
import net.stream_datagrams;
import net.udp_route;
import net.udp_authorization;
import xudp;
import xudp.client_sessions;
import xudp.client_io;
import config;
import mux.sing_wire;
import :mux_inbound;
namespace relay {
    namespace {
        using Incoming=shadowsocks::detail::InboundStream<io::tcp_socket>;
        auto sniff_ss(void* context,sniff::TcpSniffer& sniffer,Clock::time_point deadline) -> capy::task<sniff::TcpReadResult> {
            auto& incoming=*static_cast<Incoming*>(context);std::array<std::uint8_t,4096> buffer{};
            for(;;) {
                auto state=sniffer.limit();
                if(state.status!=sniff::TcpStatus::need_more)co_return {sniff::TcpReadStop::classified,state,{}};
                if(Clock::now()>=deadline)co_return {sniff::TcpReadStop::deadline,state,{}};
                auto result=co_await incoming.read_sniff(std::span(buffer).first(std::min(buffer.size(),sniffer.remaining())),deadline);
                if(!result) {
                    if(result.error()==shadowsocks::detail::ReadError::timeout)co_return {sniff::TcpReadStop::deadline,sniffer.current(),{}};
                    co_return {sniff::TcpReadStop::io_error,sniffer.current(),std::make_error_code(std::errc::io_error)};
                }
                if(!*result)co_return {sniff::TcpReadStop::eof,sniffer.finish(),{}};
                auto fed=sniffer.feed(std::span(buffer).first(*result));
                if(fed.consumed!=*result)co_return {sniff::TcpReadStop::io_error,fed,std::make_error_code(std::errc::protocol_error)};
            }
        }
        struct Profile {
            std::vector<std::uint8_t> key;
            shadowsocks::ReplayTable replay{65536};
            explicit Profile(std::span<std::uint8_t const> value) : key(value.begin(),value.end()) {}
            ~Profile() { crypto::cleanse(key); }
        };
        struct IdentityProfile {
            std::vector<std::uint8_t> key;
            std::vector<shadowsocks::detail::TcpIdentityUser> users;
            shadowsocks::detail::IdentityTable user_index;
            std::vector<std::string> names;
            explicit IdentityProfile(std::span<std::uint8_t const> identity) : key(identity.begin(),identity.end()) {}
            ~IdentityProfile() {crypto::cleanse(key);}
        };
        // Retain static profiles for the process lifetime so destroying and recreating
        // a listener cannot erase live replay records for a reused key. Dynamic SSMAPI
        // users use a bounded-retention pool that evicts unreferenced keys after the
        // replay window elapses.
        struct ProfilePools {
            std::mutex mutex;
            std::vector<std::shared_ptr<Profile>> permanent;
            struct DynamicEntry {
                std::shared_ptr<Profile> profile;
                std::optional<Clock::time_point> unreferenced_since;
            };
            std::vector<DynamicEntry> dynamic;
        };
        auto profile_pools() -> ProfilePools& {
            static ProfilePools pools;
            return pools;
        }
        auto shared_profile(std::span<std::uint8_t const> key) -> std::expected<Profile*,std::string> {
            auto& pools = profile_pools();
            std::lock_guard lock(pools.mutex);
            for (auto const& profile : pools.permanent)
                if (crypto::constant_time_equal(profile->key,key)) return profile.get();
            for (auto it = pools.dynamic.begin(); it != pools.dynamic.end(); ++it) {
                if (crypto::constant_time_equal(it->profile->key, key)) {
                    auto p = std::move(it->profile);
                    pools.dynamic.erase(it);
                    auto* result = p.get();
                    pools.permanent.push_back(std::move(p));
                    return result;
                }
            }
            auto profile=std::make_shared<Profile>(key);
            auto* result=profile.get();
            pools.permanent.push_back(std::move(profile)); return result;
        }
        auto dynamic_profile(std::span<std::uint8_t const> key) -> std::shared_ptr<Profile> {
            auto& pools = profile_pools();
            auto const now = Clock::now();
            constexpr auto kRetention = std::chrono::seconds(90);
            std::lock_guard lock(pools.mutex);
            for (auto const& profile : pools.permanent)
                if (crypto::constant_time_equal(profile->key, key)) return profile;
            std::shared_ptr<Profile> found;
            std::erase_if(pools.dynamic, [&](ProfilePools::DynamicEntry& entry) noexcept {
                if (!found && crypto::constant_time_equal(entry.profile->key, key)) {
                    entry.unreferenced_since.reset();
                    found = entry.profile;
                    return false;
                }
                if (entry.profile.use_count() > 1) {
                    entry.unreferenced_since.reset();
                    return false;
                }
                if (!entry.unreferenced_since) {
                    entry.unreferenced_since = now;
                    return false;
                }
                return now - *entry.unreferenced_since >= kRetention;
            });
            if (found) return found;
            auto created = std::make_shared<Profile>(key);
            pools.dynamic.push_back({created, std::nullopt});
            return created;
        }
        struct DynamicTable {
            std::shared_ptr<std::vector<std::shared_ptr<ShadowsocksDynamicUser>> const> snap;
            std::vector<shadowsocks::detail::TcpIdentityUser> users;
            std::vector<std::shared_ptr<ShadowsocksDynamicUser>> dyn_refs;
            std::vector<std::shared_ptr<Profile>> owned_profiles;
            shadowsocks::detail::IdentityTable user_index;
        };

        auto cached_dynamic_table(ShadowsocksUserDirectory const& dir, IdentityProfile const* identity,
            std::size_t key_size) -> std::shared_ptr<DynamicTable const> {
            struct Slot {
                std::uint64_t dir_id = 0, rev = 0;
                IdentityProfile const* identity = nullptr;
                std::size_t key_size = 0;
                std::shared_ptr<DynamicTable const> table;
            };
            thread_local std::array<Slot, 4> cache{};
            thread_local std::size_t next_slot = 0;
            auto const did = dir.id();
            auto const rev = dir.revision();
            for (auto const& s : cache) {
                if (s.dir_id == did && s.rev == rev && s.identity == identity && s.key_size == key_size)
                    return s.table;
            }
            auto snap = dir.snapshot();
            auto built = std::make_shared<DynamicTable>();
            built->snap = snap;
            if (identity) {
                built->users.assign(identity->users.begin(), identity->users.end());
                built->dyn_refs.resize(built->users.size());
            }
            built->users.reserve(built->users.size() + snap->size());
            built->dyn_refs.reserve(built->dyn_refs.size() + snap->size());
            built->owned_profiles.reserve(snap->size());
            for (auto const& entry : *snap) {
                if (entry->key_len != key_size || entry->removed.load(std::memory_order_acquire) ||
                    !entry->enabled.load(std::memory_order_acquire)) continue;
                auto owner = dynamic_profile(entry->key_span());
                if (!owner) continue;
                built->users.push_back({entry->key_span(), &owner->replay, entry->identity_hash});
                built->dyn_refs.push_back(entry);
                built->owned_profiles.push_back(std::move(owner));
            }
            built->user_index = shadowsocks::detail::IdentityTable(built->users);
            std::shared_ptr<DynamicTable const> result = std::move(built);
            if (dir.revision() == rev) cache[next_slot++ & 3u] = Slot{did, rev, identity, key_size, result};
            return result;
        }

        struct RelayInbound {
            Incoming& incoming;
            static constexpr std::size_t max_write_chunk = 65472;
            auto read(std::span<std::uint8_t> bytes) {
                return incoming.read(bytes,Clock::time_point::max());
            }
            auto send(std::span<std::uint8_t const> bytes) {
                return incoming.send(bytes,Clock::time_point::max());
            }
            auto close_output() { return incoming.close_output(); }
            auto cancel() noexcept -> void { incoming.cancel(); }
        };
        using UotHooks=net::stream_datagrams::NoHooks;
        struct DynamicTcpGuard {
            std::shared_ptr<ShadowsocksDynamicUser> user;
            ~DynamicTcpGuard() { if (user) user->tcp_sessions.fetch_sub(1, std::memory_order_relaxed); }
        };
        [[gnu::noinline]] auto serve_ordered_tcp(Session& session, io::io_context& context,
            socks5::Request const& target, Incoming& incoming) -> capy::task<bool> {
            OrderedTcpRequest route; if (!route.prepare(session, target)) co_return false;
            auto const& ordered = *session.ordered_tcp; auto deadline = session.handshake_deadline;
            sniff::TcpSniffer sniffer(ordered.sniff_max_bytes); rules::ProgramCursor cursor;
            auto branch = [&]() -> capy::task<capy::results<OrderedTcpResult>> {
                auto result = co_await execute_ordered_tcp(session, context, ordered.program, cursor, route.input, sniffer,
                    route.candidates, route.endpoints, ordered.fallback,
                    std::min(deadline, Clock::now() + ordered.sniff_timeout), deadline, ordered.unknown_policy, &incoming, &sniff_ss);
                co_return capy::results<OrderedTcpResult>{std::make_error_code(std::errc::operation_canceled), std::move(result)};
            };
            auto [signal, result, watch] = co_await capy::when_all(branch(), watch_client_error(session));
            (void)signal; (void)watch;
            if (session.closed || result.stop != sniff::RouteTcpStop::terminal || result.code) co_return false;
            sniff::TcpReplay replay(result.first_sent ? std::span<std::uint8_t const>{} : sniffer.wire());
            co_return co_await replay_ordered_tcp(session, replay, deadline);
        }
        auto serve(Session& session,io::io_context& context,rules::RouteProgram const& policy,
                   std::span<std::uint8_t const> key,shadowsocks::ReplayTable* replay,
                   shadowsocks::CipherMethod method,IdentityProfile const* identity=nullptr,
                   std::optional<config::InboundMultiplexConfig> multiplex={}) -> capy::task<> {
            auto fail=[&] { session.close(); session.done=true; };
            std::shared_ptr<DynamicTable const> dyn_table;
            std::span<shadowsocks::detail::TcpIdentityUser const> users;
            shadowsocks::detail::IdentityTable const* user_index = nullptr;
            bool const use_dynamic = method == shadowsocks::CipherMethod::aes && session.ss_dynamic_users;
            if (use_dynamic) {
                dyn_table = cached_dynamic_table(*session.ss_dynamic_users, identity, key.size());
                if (!dyn_table || dyn_table->users.empty()) {
                    (void)session.client.set_option(io::socket_option::linger(true, 0));
                    fail(); co_return;
                }
                users = dyn_table->users;
                user_index = &dyn_table->user_index;
                replay = nullptr;
            } else if (identity) {
                users = identity->users;
                user_index = &identity->user_index;
            }
            auto request=co_await shadowsocks::detail::receive_request(session.client,key,replay,
                                                                        session.started+std::chrono::seconds(10),users,method,user_index);
            if (!request || session.closed) {
                if (!session.closed && !request && request.error()==shadowsocks::detail::ServerReadError::invalid_request)
                    (void)session.client.set_option(io::socket_option::linger(true, 0));
                fail(); co_return;
            }
            DynamicTcpGuard dyn_guard;
            if (request->user) {
                key=users[*request->user].key;
                if (use_dynamic && dyn_table->dyn_refs[*request->user]) {
                    auto const& dyn = dyn_table->dyn_refs[*request->user];
                    if (!dyn->admits()) {
                        (void)session.client.set_option(io::socket_option::linger(true, 0));
                        fail(); co_return;
                    }
                    session.user_accounting = dyn;
                    session.auth_user = dyn->username;
                    dyn->tcp_sessions.fetch_add(1, std::memory_order_relaxed);
                    dyn_guard.user = dyn;
                    if (!session.admit_principal(dyn->username)) { fail(); co_return; }
                } else if (identity && !session.admit_principal(identity->names[*request->user])) {
                    fail(); co_return;
                }
            }
            Incoming incoming(session.client,key,std::move(*request));
            auto address=incoming.address();
            if (address.size()==uot::v2_destination.size()+4 && address[0]==3 && address[1]==uot::v2_destination.size() &&
                std::ranges::equal(address.subspan(2,uot::v2_destination.size()),uot::v2_destination) &&
                address[address.size()-2]==0 && address.back()==0) {
                if(session.ordered_tcp && !session.ordered_tcp->udp){fail();co_return;}
                session.relaying=true; session.touched=Clock::now();
                uot::RequestDecoder request;
                std::array<std::uint8_t,260> bytes{};
                std::size_t begin=0,end=0;
                while (!session.closed && !request.request()) {
                    auto received=co_await incoming.read(bytes,Clock::now()+std::chrono::seconds(300));
                    if (!received || !*received || *received>bytes.size()) { fail(); co_return; }
                    auto fed=request.feed(std::span(bytes).first(*received));
                    if (fed.status!=uot::Status::incomplete && fed.status!=uot::Status::accepted) { fail(); co_return; }
                    if (request.request()) { begin=fed.consumed; end=*received; }
                }
                if (session.closed || !request.request()) { fail(); co_return; }
                auto config=*request.request();
                session.begin_traffic(TrafficProtocol::shadowsocks_uot,config.connected ? config.destination.port : 0);
                session.select_traffic_path(ConnectPath::datagrams);
                auto resolver=[&](std::string name,std::uint16_t port,Clock::time_point deadline) {
                    return resolve_udp_domain(session,context,std::move(name),port,deadline);
                };
                auto source=source_endpoint(session,session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
                auto router=session.ordered_tcp ? ordered_datagram_router(session,context,source) : net::stream_datagrams::OrderedRouter{};
                net::stream_datagrams::Server<Session,Incoming,decltype(resolver),UotHooks> state(session,context,incoming,policy,resolver,
                    {net::AddressWire::uot,config.connected,false},config.destination,source,std::move(router));
                try { (void)co_await capy::when_all(net::stream_datagrams::tasks(state,std::span(bytes).subspan(begin,end-begin))); }
                catch (...) { session.close(); state.cancel(); }
                fail(); co_return;
            }
            auto addr = incoming.address();
            if (addr.size() > 262) { fail(); co_return; }
            std::array<std::uint8_t, 265> bytes{5, 1, 0};
            std::copy_n(addr.begin(), addr.size(), bytes.begin() + 3);
            auto target = socks5::parse_request(std::span(bytes).first(3 + addr.size()));
            if (target.status!=socks5::Status::accepted) { fail(); co_return; }
            if (multiplex && multiplex->enabled && target.address_type==3 && addr.size()>=2 &&
                mux::sing::is_mux_destination(
                    std::string_view(reinterpret_cast<char const*>(addr.data()+2),addr[1]),
                    target.port)) {
                RelayInbound relay{incoming};
                co_await serve_mux_session(session,context,policy,relay,*multiplex);
                fail(); co_return;
            }
            session.begin_traffic(TrafficProtocol::shadowsocks,target.port);
            if(session.ordered_tcp) {
                if(!co_await serve_ordered_tcp(session,context,target,incoming)){fail();co_return;}
            } else {
                auto result=co_await dial(session,context,policy,target);
                if (result || session.closed) { fail(); co_return; }
            }
            session.relaying=true; session.touched=Clock::now();
            RelayInbound relay{incoming};
            try {
                auto first=stream_relay::direction(session,stream_relay::upload(session,relay));
                auto second=stream_relay::direction(session,stream_relay::download(session,relay));
                (void)co_await capy::when_all(std::move(first),std::move(second));
            } catch (...) {
                session.close();
            }
            fail();
        }
    }
    auto make_shadowsocks_inbound_factory(std::span<std::uint8_t const> key,std::span<ShadowsocksUserKey const> users,ShadowsocksCipher cipher,std::optional<config::InboundMultiplexConfig> multiplex)
        -> std::expected<InboundFactory,std::string> {
        if (key.size()!=16 && key.size()!=32) return std::unexpected("invalid Shadowsocks 2022 key length");
        if (cipher==ShadowsocksCipher::chacha20 && (key.size()!=32 || !users.empty()))
            return std::unexpected("ChaCha20 requires a 32-byte key and has no identity headers");
        auto method=cipher==ShadowsocksCipher::chacha20 ? shadowsocks::CipherMethod::chacha20 : shadowsocks::CipherMethod::aes;
        if (!users.empty()) {
            auto profile=std::make_unique<IdentityProfile>(key);
            profile->users.reserve(users.size());
            profile->names.reserve(users.size());
            containers::FlatHashSet<std::string_view> seen_names;
            seen_names.reserve(users.size());
            std::set<shadowsocks::IdentityBlock> seen_hashes;
            for (auto const& user:users) {
                if (user.name.empty() || user.name.size()>255 || user.key.size()!=key.size() ||
                    !seen_names.insert(user.name).second ||
                    crypto::constant_time_equal(key,user.key)) return std::unexpected("invalid Shadowsocks user");
                auto hash=shadowsocks::identity_hash(user.key);
                if (!seen_hashes.insert(hash).second)
                    return std::unexpected("duplicate Shadowsocks user key");
                auto owner=shared_profile(user.key);
                if (!owner) return std::unexpected(owner.error());
                profile->users.push_back({(*owner)->key,&(*owner)->replay,hash});
                profile->names.emplace_back(user.name);
            }
            profile->user_index = shadowsocks::detail::IdentityTable(profile->users);
            return InboundFactory([profile=std::move(profile),multiplex=std::move(multiplex)](Session& session,io::io_context& context,rules::RouteProgram const& policy) {
                return serve(session,context,policy,profile->key,nullptr,shadowsocks::CipherMethod::aes,profile.get(),multiplex);
            });
        }
        auto profile=shared_profile(key);
        if (!profile) return std::unexpected(profile.error());
        return InboundFactory([profile=*profile,method,multiplex=std::move(multiplex)](Session& session,io::io_context& context,rules::RouteProgram const& policy) {
            return serve(session,context,policy,profile->key,&profile->replay,method,nullptr,multiplex);
        });
    }
}
