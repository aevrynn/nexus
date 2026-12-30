import std;
import crypto;
import snell.record;
import snell.cipher;
import snell.users;
import snell.owner;
import snell.replay;
import snell.async_record;
import snell.server_start;
import snell.client_start;
import snell.client_owner;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_server;
import snell.v6_client;
import capy;
import corosio;

namespace io = ::corosio;
using namespace std::chrono_literals;

namespace {
    auto to_bytes(std::string_view s) -> snell::Bytes { return snell::Bytes(s.begin(), s.end()); }

    auto from_hex(std::string_view hex) -> snell::Bytes {
        auto nibble = [](char c) -> std::uint8_t {
            if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
            if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
            return 0;
        };
        snell::Bytes out;
        out.reserve(hex.size() / 2);
        for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
            out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
        return out;
    }

    struct PipeHalf {
        std::deque<std::uint8_t> buf;
        capy::async_event readable;
        bool peer_closed = false, canceled = false;
    };

    struct PipeEnd {
        std::shared_ptr<PipeHalf> rx, tx;
        std::size_t max_chunk = 128;

        auto cancel() noexcept -> void { rx->canceled = true; rx->readable.set(); tx->peer_closed = true; tx->readable.set(); }

        auto read_some(capy::mutable_buffer out) -> capy::task<capy::results<std::size_t>> {
            for (;;) {
                if (rx->canceled) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled), 0};
                if (!rx->buf.empty()) {
                    auto const n = std::min({out.size(), max_chunk, rx->buf.size()});
                    auto* dst = static_cast<std::uint8_t*>(out.data());
                    for (std::size_t i = 0; i < n; ++i) { dst[i] = rx->buf.front(); rx->buf.pop_front(); }
                    if (rx->buf.empty() && !rx->peer_closed) rx->readable.clear();
                    co_return capy::results<std::size_t>{std::error_code{}, n};
                }
                if (rx->peer_closed) co_return capy::results<std::size_t>{std::error_code{}, 0};
                auto [ec] = co_await rx->readable.wait();
                if (ec) co_return capy::results<std::size_t>{ec, 0};
            }
        }

        auto write_some(capy::const_buffer in) -> capy::task<capy::results<std::size_t>> {
            if (rx->canceled || tx->peer_closed) co_return capy::results<std::size_t>{std::make_error_code(std::errc::broken_pipe), 0};
            auto const n = std::min(in.size(), max_chunk);
            auto const* p = static_cast<std::uint8_t const*>(in.data());
            tx->buf.insert(tx->buf.end(), p, p + n);
            tx->readable.set();
            co_return capy::results<std::size_t>{std::error_code{}, n};
        }
    };

    auto make_pipe(std::size_t chunk = 128) -> std::pair<PipeEnd, PipeEnd> {
        auto a = std::make_shared<PipeHalf>(), b = std::make_shared<PipeHalf>();
        return {PipeEnd{a, b, chunk}, PipeEnd{b, a, chunk}};
    }

    template<class F>
    auto as_unit(F&& fn) -> capy::task<capy::results<>> {
        co_await fn();
        co_return capy::results<>{};
    }

    template<class A, class B>
    auto run_pair(A&& a, B&& b) -> capy::task<> {
        (void)co_await capy::when_all(as_unit(std::forward<A>(a)), as_unit(std::forward<B>(b)));
    }

    auto test_validation_and_users() -> bool {
        if (snell::v6::parse_mode("") != snell::v6::Mode::default_shaped) return false;
        if (snell::v6::parse_mode("default") != snell::v6::Mode::default_shaped) return false;
        if (snell::v6::parse_mode("unshaped") != snell::v6::Mode::unshaped) return false;
        if (snell::v6::parse_mode("unsafe-raw") != snell::v6::Mode::unsafe_raw) return false;
        if (snell::v6::parse_mode("invalid").has_value()) return false;

        for (std::size_t bad : {std::size_t{0}, std::size_t{1}, std::size_t{11}, std::size_t{256}}) {
            if (snell::v6::ClientCredential::create(snell::Bytes(bad, 'k'), snell::v6::Mode::default_shaped).has_value()) return false;
            if (snell::v6::ServerCredential::create(snell::Bytes(bad, 'k'), snell::v6::Mode::unshaped).has_value()) return false;
            if (snell::v6::Profile::derive(snell::Bytes(bad, 'k')).has_value()) return false;
        }
        for (std::size_t good : {std::size_t{12}, std::size_t{32}, std::size_t{255}}) {
            if (!snell::v6::ClientCredential::create(snell::Bytes(good, 'k'), snell::v6::Mode::default_shaped)) return false;
            if (!snell::v6::ServerCredential::create(snell::Bytes(good, 'k'), snell::v6::Mode::default_shaped)) return false;
        }

        std::array<bool, 4> seen_gen{};
        std::array<bool, 3> seen_mix{};
        for (int i = 0; i < 64; ++i) {
            auto prof = snell::v6::Profile::derive(to_bytes("snell-v6-profile-coverage-" + std::to_string(i)));
            if (!prof) return false;
            seen_gen[prof->generator()] = true;
            seen_mix[prof->mix_mode()] = true;
            std::array<std::uint8_t, 16> salt{};
            for (std::size_t k = 0; k < 16; ++k) salt[k] = static_cast<std::uint8_t>(i + k * 13);
            snell::Bytes block(prof->salt_block_len());
            prof->fill_padding(0xffffffffu, block);
            prof->write_salt_block(salt, block);
            if (prof->extract_salt(block) != salt) return false;
        }
        if (!std::ranges::all_of(seen_gen, std::identity{}) || !std::ranges::all_of(seen_mix, std::identity{})) return false;

        if (snell::UserTable::create({}).error() != snell::UserTableError::no_users) return false;
        std::vector<snell::SnellUser> bad_empty{{"a", {}}}, bad_long{{"a", snell::Bytes(256, 'x')}};
        std::vector<snell::SnellUser> bad_dup{{"a", to_bytes("same")}, {"b", to_bytes("same")}};
        if (snell::UserTable::create(bad_empty).error() != snell::UserTableError::empty_userkey) return false;
        if (snell::UserTable::create(bad_long).error() != snell::UserTableError::userkey_too_long) return false;
        if (snell::UserTable::create(bad_dup).error() != snell::UserTableError::duplicate_userkey) return false;

        std::vector<snell::SnellUser> users{{"alice", to_bytes("alice-key-1")}, {"", to_bytes("unnamed-key-2")}, {"charlie", to_bytes("charlie-longer-userkey-3")}};
        auto table = snell::UserTable::create(users);
        if (!table || table->size() != 3) return false;
        auto m0 = table->authenticate(to_bytes("alice-key-1"));
        auto m1 = table->authenticate(to_bytes("unnamed-key-2"));
        auto m2 = table->authenticate(to_bytes("charlie-longer-userkey-3"));
        if (!m0 || m0->index != 0 || m0->name != "alice") return false;
        if (!m1 || m1->index != 1 || !m1->name.empty()) return false;
        if (!m2 || m2->index != 2 || m2->name != "charlie") return false;
        if (table->authenticate(to_bytes("alice-key-1x")).has_value() || table->authenticate(to_bytes("alice-key-")).has_value() || table->authenticate({}).has_value())
            return false;
        return true;
    }

    auto test_sing_snell_golden_vectors() -> capy::task<bool> {
        auto dl = std::chrono::steady_clock::now() + 5s;
        auto const psk = to_bytes("snell-v6-vec-psk-00");
        auto const user = to_bytes("alice-key");

        constexpr std::string_view go_default_hex =
            "9242c690d2131a5473d79423f9c32777101751a00514502495e7a77335a041d1"
            "35431871f69cc93619b871d1f054e26ea27061c472c9278853b5c8e511a519f5"
            "007240b52279d6b6d4c991f93232914921f277177163c7104988256334b0e2a7"
            "596485c124573173a742e12237b2787906b1115582c5b5db79526761d59f106f"
            "2b63656a972f03dbd7d982b03772c15014a25902e9895210e70829a73352f939"
            "52c15623592552c871b241037011f7a2a9f4e210f150931190e4c998e9c24979"
            "38e818602980a9f34229075039a1b0f1572330b2d2b215098159c748998019b8"
            "e425b77789e9638376f1d8958642a74764225128b166e7931493558407f0e764"
            "b14330b35278c06072b369c340485994f67911f291771592629179d088d17033"
            "81f70985a582135479d1a1772521c1116092d0a52011b2922638c19079b0c248"
            "881783c21362a5d1015128010831d966c624d3a058f646d347e93858e90608d8"
            "60521049f634b9e162b8c0998882a9738203b333037069d8b9b2c8f2e6391152"
            "77b0f048117216f6a9b3a3b8e23948617148a312c221b923500091a950d610b4"
            "b1c1c973868781979892c436c305109992b106038702f5f2b32805597511c0a8"
            "b9e1c5702550b58757904628e1f135e8d2d17943f1c956a0e992f1556915c063"
            "c7b071f091a2622070e55885e97919d3198872e34112a7e428685633f7c792c8"
            "35c67784d7287802876169782823b1b802f8f79981d8a6e84073a003396372f0"
            "e8390046b110e27390f0c25515e667c2c808822821d1a01962d3e921d2b5a3b6"
            "981014f517069270692897c338e0562221a7f207f7a996c7e955b259d5180868"
            "e2c7b1e31722d7d045a588c9d76247a27108b03766f04000e257c588e28739c7"
            "d245040460b34649387627378041f95031d031e544a501852527e0f58223a046"
            "767838b07381745030b135c099918948225450f6b7e6e251130084b299784243"
            "0416f0631039e76917113239c7219423e773d944d0334139c688e2b211825657"
            "910502e0b04447d1388684c232a34233f841755247225789295407a1b8d11996"
            "177162532027f6a667c14351205319f153706980e160d7e337e220f679c19129"
            "110797e88391c210986522e0b239f902b0a2960640b7d891e0f488b3e3b2f0e2"
            "79e64889d38974b9d152b6b0b7732521c8943350224386d9b245c6d250f06250"
            "1290427752a0406642534712d17747f50913d2c1811749f33978c489a803b212"
            "78d39879f7405230f111c85950e30200a0295924320033251710230345c019e9"
            "c5a34714c0c2e83904c1e2a231d2778507a82842d99361f1369895282772f403"
            "58e2d9b14813617043402540e4817427e1a1375309f6312655e3e12269440260"
            "d5e516e9e2824380902828c8a482a1c7a0006211f93131d22272f4718287b3f2"
            "37082078f3729039a513b1c93144516088d939a0a961a2c907b352f2502545a4"
            "45a676e07901b9491eaea3992de32bc87c813c928330999e731769d2d0201ae6"
            "0445c9f498c8ba431c71894576904c03c7c9e58e";
        {
            auto [cli, srv] = make_pipe(37);
            auto wire = from_hex(go_default_hex);
            srv.rx->buf.insert(srv.rx->buf.end(), wire.begin(), wire.end());
            srv.rx->peer_closed = true;
            srv.rx->readable.set();
            auto cred = snell::v6::ServerCredential::create_multi(psk, snell::v6::Mode::default_shaped, {{"alice", user}});
            if (!cred) co_return false;
            snell::v6::ServerOwner<64> owner(std::move(*cred), 60s, std::make_shared<snell::ReplayCache<64>>());
            auto st = co_await owner.start(srv, dl);
            if (!st || st->request.command != 5 || st->request.host != "example.com" || st->request.port != 443 ||
                st->early != to_bytes("hi-v6") || st->user_index != 0 || owner.user_name(st->user_index) != "alice") co_return false;
            // Bit-for-bit deterministic re-encode match against Go sing-snell's 1108-byte shaped wire capture!
            auto prof = snell::v6::Profile::derive(psk);
            if (!prof || !st->reader.salt()) co_return false;
            auto writer = snell::v6::RecordWriter::create_with_salt(
                snell::v6::Mode::default_shaped, psk, &*prof, *st->reader.salt());
            auto req_bytes = snell::encode_request(snell::Request{5, "example.com", 443}, user);
            if (!writer || !req_bytes) co_return false;
            auto parsed = snell::parse_request(*req_bytes);
            if (!parsed || parsed->client_id.data() != req_bytes->data() + 3 ||
                !std::ranges::equal(parsed->client_id, user)) co_return false;
            auto early_hi = to_bytes("hi-v6");
            req_bytes->insert(req_bytes->end(), early_hi.begin(), early_hi.end());
            snell::Bytes reencoded;
            if (!writer->encode_stream(*req_bytes, 1700000000, reencoded) || reencoded != wire) co_return false;
        }

        constexpr std::string_view go_unshaped_hex =
            "3ffc773bf7898be0807fb8f2c8c69984f575c246aaab29b32bf1a54c130a4bd1"
            "1b67279f299bd2009d06841641f8f06fd468ddac223018b035ecf5d5ee626914"
            "26c0a5dab05bb9fe15b7cfbbfc59ae37800872a7baa8f4bbf0e04a4cbc89e0f7"
            "e489d79745120fcb0f17eba6f433b95030db5e221a2daf62ec70a7d1395f3685"
            "937ac7c091d72526c727db9818a9e76bf716ef9c57ce00ed0c698b";
        constexpr std::string_view go_raw_hex =
            "04000000000021010509616c6963652d6b65790b6578616d706c652e636f6d01"
            "bb70696e672d7636040000000000052d6d6f726504000000000000";
        for (auto [mode, hex] : std::array<std::pair<snell::v6::Mode, std::string_view>, 2>{
                 {{snell::v6::Mode::unshaped, go_unshaped_hex}, {snell::v6::Mode::unsafe_raw, go_raw_hex}}}) {
            auto [cli, srv] = make_pipe(13);
            auto wire = from_hex(hex);
            srv.rx->buf.insert(srv.rx->buf.end(), wire.begin(), wire.end());
            srv.rx->peer_closed = true;
            srv.rx->readable.set();
            auto cred = snell::v6::ServerCredential::create_multi(psk, mode, {{"alice", user}});
            if (!cred) co_return false;
            snell::v6::ServerOwner<64> owner(std::move(*cred), 60s, std::make_shared<snell::ReplayCache<64>>());
            auto st = co_await owner.start(srv, dl);
            if (!st || st->request.host != "example.com" || st->request.port != 443 || st->early != to_bytes("ping-v6"))
                co_return false;
            auto next = co_await snell::v6::receive_record(srv, st->reader, {}, dl);
            auto eof = co_await snell::v6::receive_record(srv, st->reader, {}, dl);
            if (!next || *next != to_bytes("-more") || !eof || !eof->empty()) co_return false;
            // Bit-for-bit deterministic re-encode match against Go sing-snell unshaped & unsafe-raw captures!
            std::array<std::uint8_t, 16> salt{};
            if (st->reader.salt()) salt = *st->reader.salt();
            auto writer = snell::v6::RecordWriter::create_with_salt(mode, psk, nullptr, salt);
            auto req_bytes = snell::encode_request(snell::Request{5, "example.com", 443}, user);
            if (!writer || !req_bytes) co_return false;
            auto early_p = to_bytes("ping-v6");
            req_bytes->insert(req_bytes->end(), early_p.begin(), early_p.end());
            snell::Bytes r1, r2, r3, all;
            if (!writer->encode_stream(*req_bytes, 1700000000, r1) ||
                !writer->encode_stream(to_bytes("-more"), 1700000000, r2) ||
                !writer->encode_eof(1700000000, r3)) co_return false;
            all.insert(all.end(), r1.begin(), r1.end());
            all.insert(all.end(), r2.begin(), r2.end());
            all.insert(all.end(), r3.begin(), r3.end());
            if (all != wire) co_return false;
        }
        co_return true;
    }

    auto test_security_and_edge_cases() -> capy::task<bool> {
        auto dl = std::chrono::steady_clock::now() + 5s;
        auto const psk = to_bytes("snell-v6-sec-psk-abcdefghijkl");
        std::array<std::uint8_t, 16> fixed_salt{};
        for (std::size_t i = 0; i < 16; ++i) fixed_salt[i] = static_cast<std::uint8_t>(0xa0 + i);

        // 1. Replay rejection + unauthenticated attempts must NOT pollute replay cache.
        for (auto mode : {snell::v6::Mode::default_shaped, snell::v6::Mode::unshaped}) {
            auto replay = std::make_shared<snell::ReplayCache<64>>();
            auto sc = snell::v6::ServerCredential::create_multi(psk, mode, {{"good", to_bytes("good-key")}});
            auto bad_cc = snell::v6::ClientCredential::create(psk, mode, to_bytes("wrong-key"));
            auto good_cc = snell::v6::ClientCredential::create(psk, mode, to_bytes("good-key"));
            if (!sc || !bad_cc || !good_cc) co_return false;
            snell::v6::ServerOwner<64> srv_owner(std::move(*sc), 60s, replay);
            snell::v6::ClientOwner bad_cli(std::move(*bad_cc)), good_cli(std::move(*good_cc));

            {
                auto [c, s] = make_pipe(128);
                std::expected<snell::v6::RecordWriter, snell::IoError> w = std::unexpected(snell::IoError::state);
                std::expected<snell::v6::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
                co_await run_pair(
                    [&]() -> capy::task<> { w = co_await bad_cli.start_with_salt(c, snell::Request{5, "a.test", 443}, {}, fixed_salt, dl); },
                    [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
                if (!w || st.has_value() || st.error() != snell::StartError::unauthorized) co_return false;
            }
            {
                auto [c, s] = make_pipe(128);
                std::expected<snell::v6::RecordWriter, snell::IoError> w = std::unexpected(snell::IoError::state);
                std::expected<snell::v6::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
                co_await run_pair(
                    [&]() -> capy::task<> { w = co_await good_cli.start_with_salt(c, snell::Request{5, "a.test", 443}, {}, fixed_salt, dl); },
                    [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
                if (!w || !st || srv_owner.user_name(st->user_index) != "good") co_return false;
            }
            {
                auto [c, s] = make_pipe(128);
                std::expected<snell::v6::RecordWriter, snell::IoError> w = std::unexpected(snell::IoError::state);
                std::expected<snell::v6::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
                co_await run_pair(
                    [&]() -> capy::task<> { w = co_await good_cli.start_with_salt(c, snell::Request{5, "a.test", 443}, {}, fixed_salt, dl); },
                    [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
                if (!w || st.has_value() || st.error() != snell::StartError::replay) co_return false;
            }
        }

        // 2. UDP tunnel handshake with trailing bytes must be rejected.
        {
            auto sc = snell::v6::ServerCredential::create(psk, snell::v6::Mode::default_shaped);
            auto cc = snell::v6::ClientCredential::create(psk, snell::v6::Mode::default_shaped);
            if (!sc || !cc) co_return false;
            snell::v6::ServerOwner<32> srv_owner(std::move(*sc), 60s, std::make_shared<snell::ReplayCache<32>>());
            snell::v6::ClientOwner cli_owner(std::move(*cc));
            auto [c, s] = make_pipe(128);
            std::expected<snell::v6::RecordWriter, snell::IoError> w = std::unexpected(snell::IoError::state);
            std::expected<snell::v6::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::transport);
            co_await run_pair(
                [&]() -> capy::task<> { w = co_await cli_owner.start(c, snell::Request{6, {}, 0}, to_bytes("trailing-dgram"), dl); },
                [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
            if (!w || st.has_value() || st.error() != snell::StartError::request) co_return false;
        }

        // 3. Large userkey (200B) + long host (160B) spanning >1 shaped record on initial handshake.
        {
            snell::Bytes big_key(200, 'u');
            std::string big_host(160, 'h');
            auto sc = snell::v6::ServerCredential::create_multi(psk, snell::v6::Mode::default_shaped, {{"big", big_key}});
            auto cc = snell::v6::ClientCredential::create(psk, snell::v6::Mode::default_shaped, big_key);
            if (!sc || !cc) co_return false;
            snell::v6::ServerOwner<32> srv_owner(std::move(*sc), 60s, std::make_shared<snell::ReplayCache<32>>());
            snell::v6::ClientOwner cli_owner(std::move(*cc));
            auto [c, s] = make_pipe(128);
            std::expected<snell::v6::RecordWriter, snell::IoError> w = std::unexpected(snell::IoError::state);
            std::expected<snell::v6::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
            co_await run_pair(
                [&]() -> capy::task<> { w = co_await cli_owner.start(c, snell::Request{5, big_host, 8443}, to_bytes("early!"), dl); },
                [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
            if (!w || !st || st->request.host != big_host || st->request.port != 8443 ||
                st->early != to_bytes("early!") || srv_owner.user_name(st->user_index) != "big") co_return false;
        }

        // 4. Tampering with salt, prefix AAD, header, padding AAD, or payload fails auth.
        {
            auto prof = snell::v6::Profile::derive(psk);
            if (!prof) co_return false;
            auto writer = snell::v6::RecordWriter::create(snell::v6::Mode::default_shaped, psk, &*prof);
            if (!writer) co_return false;
            snell::Bytes wire;
            if (!writer->encode_stream(to_bytes("authentic-payload-data"), 1700000000, wire)) co_return false;
            auto const salt_sz = prof->salt_block_len(), pref_sz = prof->record_prefix_len(0);
            auto const orig_salt = prof->extract_salt(snell::View(wire).first(salt_sz));
            std::size_t salt_flip = salt_sz;
            for (std::size_t k = 0; k < salt_sz; ++k) {
                auto probe = wire;
                probe[k] ^= 0x01;
                if (prof->extract_salt(snell::View(probe).first(salt_sz)) != orig_salt) { salt_flip = k; break; }
            }
            if (salt_flip == salt_sz) co_return false;
            for (std::size_t pos : {salt_flip, salt_sz, salt_sz + pref_sz, salt_sz + pref_sz + 23, wire.size() - 1}) {
                auto corrupted = wire;
                corrupted[pos] ^= 0x01;
                auto reader = snell::v6::RecordReader::create(snell::v6::Mode::default_shaped, &*prof);
                if (!reader || !reader->init_salt_block(snell::View(corrupted).first(salt_sz), psk)) co_return false;
                if (auto hdr = reader->read_header(snell::View(corrupted).subspan(salt_sz, reader->header_wire_size())); hdr) {
                    auto const off = salt_sz + pref_sz + snell::v6::header_cipher_len;
                    auto const bsz = reader->body_wire_size();
                    if (off + bsz <= corrupted.size()) {
                        snell::Bytes mut(corrupted.begin() + static_cast<std::ptrdiff_t>(off),
                                         corrupted.begin() + static_cast<std::ptrdiff_t>(off + bsz));
                        if (reader->read_body(mut).has_value()) co_return false;
                    }
                }
            }
        }

        // 5. v5 ServerOwner multi-user + ping auth & replay isolation check (A-M12).
        {
            auto v5_psk = to_bytes("snell-v5-multi-psk");
            auto v5_cred = snell::Credential::create_multi(v5_psk, {{"u0", to_bytes("k0")}, {"u1", to_bytes("k1")}});
            auto v5_cli_cred = snell::Credential::create(v5_psk, to_bytes("k1"));
            auto v5_no_user = snell::Credential::create(v5_psk, std::nullopt);
            if (!v5_cred || !v5_cli_cred || !v5_no_user) co_return false;
            snell::ServerOwner<2> srv_owner(std::move(*v5_cred), 60s, std::make_shared<snell::ReplayCache<2>>());
            snell::ClientOwner cli_owner(std::move(*v5_cli_cred)), unauth_cli(std::move(*v5_no_user));
            // Unauthenticated ping rejected on multi-user v5 server.
            {
                auto [c, s] = make_pipe(128);
                std::expected<snell::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
                co_await run_pair(
                    [&]() -> capy::task<> { (void)co_await unauth_cli.start(c, snell::Request{0, {}, 0}, {}, dl); },
                    [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
                if (st.has_value() || st.error() != snell::StartError::unauthorized) co_return false;
            }
            // Authenticated pings use dedicated ping_replay_ and do NOT exhaust the 2-slot tunnel replay cache!
            for (int i = 0; i < 4; ++i) {
                auto [c, s] = make_pipe(128);
                std::expected<snell::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
                co_await run_pair(
                    [&]() -> capy::task<> { (void)co_await cli_owner.start(c, snell::Request{0, {}, 0}, {}, dl); },
                    [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
                if (!st || st->request.command != 0 || srv_owner.user_name(st->user_index) != "u1") co_return false;
            }
            for (int i = 0; i < 2; ++i) {
                auto [c, s] = make_pipe(128);
                std::expected<snell::Record<snell::Cipher>, snell::IoError> w = std::unexpected(snell::IoError::state);
                std::expected<snell::ServerStart, snell::StartError> st = std::unexpected(snell::StartError::request);
                co_await run_pair(
                    [&]() -> capy::task<> { w = co_await cli_owner.start(c, snell::Request{5, "v5.test", 443}, to_bytes("hi"), dl); },
                    [&]() -> capy::task<> { st = co_await srv_owner.start(s, dl); });
                if (!w || !st || st->user_index != 1 || srv_owner.user_name(st->user_index) != "u1" || st->early != to_bytes("hi")) co_return false;
            }
        }
        // 6. Multi-record encode_stream single pre-reserve accuracy & round-trip across all 3 modes (~200 KiB payload).
        {
            auto prof = snell::v6::Profile::derive(psk);
            if (!prof) co_return false;
            snell::Bytes big(200u * 1024u);
            for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<std::uint8_t>((i * 37u + 11u) & 0xffu);
            for (auto mode : {snell::v6::Mode::default_shaped, snell::v6::Mode::unshaped, snell::v6::Mode::unsafe_raw}) {
                auto const* p = mode == snell::v6::Mode::default_shaped ? &*prof : nullptr;
                auto writer = snell::v6::RecordWriter::create(mode, psk, p);
                auto reader = snell::v6::RecordReader::create(mode, p);
                if (!writer || !reader) co_return false;
                snell::Bytes wire;
                if (!writer->encode_stream(big, 1700000100, wire) || wire.empty()) co_return false;
                if (wire.capacity() != wire.size()) co_return false; // Exact single reserve: zero extra reallocations!
                std::size_t off = 0;
                if (!reader->initialized()) {
                    auto const ssz = reader->salt_wire_size();
                    if (off + ssz > wire.size() || !reader->init_salt_block(snell::View(wire).subspan(off, ssz), psk)) co_return false;
                    off += ssz;
                }
                snell::Bytes decoded;
                decoded.reserve(big.size());
                while (off < wire.size()) {
                    auto const hsz = reader->header_wire_size();
                    if (off + hsz > wire.size() || !reader->read_header(snell::View(wire).subspan(off, hsz))) co_return false;
                    off += hsz;
                    auto const bsz = reader->body_wire_size();
                    if (off + bsz > wire.size()) co_return false;
                    auto body = reader->read_body(std::span(wire).subspan(off, bsz));
                    if (!body) co_return false;
                    decoded.insert(decoded.end(), body->begin(), body->end());
                    off += bsz;
                }
                if (decoded != big) co_return false;
            }
        }
        co_return true;
    }

    auto run_all(bool& ok) -> capy::task<> {
        ok = false;
        if (!test_validation_and_users()) co_return;
        if (!co_await test_sing_snell_golden_vectors()) co_return;
        if (!co_await test_security_and_edge_cases()) co_return;
        {
            snell::ReplayCache<0> dyn_cache;
            auto t0 = std::chrono::steady_clock::now();
            auto make_salt = [](std::uint32_t i) {
                std::array<std::uint8_t, 16> s{};
                for (int b = 0; b < 4; ++b) s[b] = static_cast<std::uint8_t>((i >> (b * 8)) & 0xffu);
                return s;
            };
            for (std::uint32_t i = 0; i < 5000; ++i) {
                auto s = make_salt(i);
                if (dyn_cache.publish(s, t0, 10s) != snell::ReplayCache<0>::Result::accepted) co_return;
            }
            if (dyn_cache.publish(make_salt(42), t0 + 1s, 10s) != snell::ReplayCache<0>::Result::replay) co_return;
            if (dyn_cache.publish(make_salt(42), t0 + 11s, 10s) != snell::ReplayCache<0>::Result::accepted) co_return;
            snell::ReplayCache<0> cap_cache{16};
            for (std::uint32_t i = 0; i < 16; ++i)
                if (cap_cache.publish(make_salt(i), t0, 10s) != snell::ReplayCache<0>::Result::accepted) co_return;
            if (cap_cache.publish(make_salt(16), t0, 10s) != snell::ReplayCache<0>::Result::full) co_return;
            snell::ReplayCache<0> unlim_cache{0};
            if (unlim_cache.capacity_limit() <= snell::ReplayCache<0>::kDefaultDynamicCap) co_return;
            std::vector<snell::SnellUser> many;
            many.reserve(2000);
            for (int i = 0; i < 2000; ++i)
                many.push_back({std::format("u{:04d}", i), to_bytes(std::format("k{:04d}-0123456789abcdef", i))});
            auto tbl = snell::UserTable::create(many);
            auto hit = tbl ? tbl->authenticate(many[1500].userkey) : std::nullopt;
            if (!tbl || !hit || hit->name != "u1500" || tbl->authenticate(to_bytes("wrong"))) co_return;
        }
        ok = true;
    }
}

int main() {
    auto ctx = io::make_io_context(false);
    bool ok = false, done = false;
    capy::run_async(ctx.get_executor(), [&]() noexcept { done = true; }, [&](std::exception_ptr) noexcept { done = true; })(run_all(ok));
    (void)ctx.run_for(10s);
    if (!done || !ok) return 1;
    std::println("Snell v6 validation, multi-user, golden vectors, replay & tampering tests passed");
    return 0;
}
