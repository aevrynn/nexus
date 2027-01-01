module;
#include <nexus/protocol_keyed.h>
export module fixture.runtime;
import std;
import fixture.worker;

namespace fixture {
    auto verify_aead(nx_key_services_v1 const& keys) noexcept -> void {
        auto& api = *keys.host->crypto;
        std::array<Byte, 32> key{};
        check(!api.create(0, key.data(), key.size()) && !api.create(NX_AES_128_GCM, key.data(), key.size()));
        constexpr std::array<Byte, 5> message{'h', 'e', 'l', 'l', 'o'};
        constexpr std::array<Byte, 16> empty_tag{
            0x58,0xe2,0xfc,0xce,0xfa,0x7e,0x30,0x61,0x36,0x7f,0x1d,0x57,0xa4,0xe7,0x45,0x5a
        };
        for (auto id : {NX_AES_128_GCM, NX_AES_256_GCM, NX_CHACHA20_POLY1305, NX_XCHACHA20_POLY1305}) {
            std::unique_ptr<nx_aead, decltype(api.destroy)> ctx{
                api.create(id, key.data(), id == NX_AES_128_GCM ? 16 : 32), api.destroy};
            check(ctx != nullptr);
            std::array<Byte, 24> iv{};
            nx_key_view nonce{iv.data(), id == NX_XCHACHA20_POLY1305 ? 24u : 12u};
            auto n = id == NX_AES_128_GCM ? 0u : message.size();
            std::array<Byte, 2 + message.size() + NX_AEAD_TAG_BYTES> storage{};
            nx_buffer block{storage.data(), 2 + n + NX_AEAD_TAG_BYTES - 1, 2, n};
            auto* start = nx_buffer_data(&block);
            std::copy_n(message.data(), n, start);
            check(api.seal(ctx.get(), &block, nonce.data, nonce.size, nullptr, 0) < 0 && block.length == n);
            ++block.capacity;
            check(!api.seal(ctx.get(), &block, nonce.data, nonce.size, nullptr, 0));
            check(block.length == n + NX_AEAD_TAG_BYTES);
            // NIST AES-128-GCM, empty plaintext and associated data.
            if (!n) check(keys.equal(start, empty_tag.data(), empty_tag.size()));
            auto saved = storage;
            start[0] ^= 1;
            check(api.open(ctx.get(), &block, nonce.data, nonce.size, nullptr, 0) < 0);
            storage = saved;
            check(!api.open(ctx.get(), &block, nonce.data, nonce.size, nullptr, 0));
            check(block.length == n && keys.equal(start, message.data(), n));

            // The same reusable context accepts both contiguous and detached
            // tags. Every successful seal below uses a different nonce.
            iv[0] = 1;
            nx_key_view plain{message.data(), message.size()}, aad{key.data(), 3};
            std::array<Byte, message.size() + NX_AEAD_TAG_BYTES> wire;
            std::array<Byte, message.size()> out;
            check(keys.seal_to(ctx.get(), nonce, plain, aad, wire.data(), wire.size() - 1) < 0);
            check(!keys.seal_to(ctx.get(), nonce, plain, aad, wire.data(), wire.size()));
            nx_key_view body{wire.data(), message.size()};
            auto* tag = wire.data() + message.size();
            check(keys.open_detached(ctx.get(), nonce, body, {}, out.data(), tag) == NX_KEY_AUTH_FAILED);
            check(!keys.open_detached(ctx.get(), nonce, body, aad, out.data(), tag) && out == message);
            iv[0] = 2;
            check(keys.seal_detached(ctx.get(), nonce, plain, aad, wire.data(), wire.data()) < 0);
            check(!keys.seal_detached(ctx.get(), nonce, plain, aad, wire.data(), tag));
            nx_key_view record{wire.data(), wire.size()};
            check(!keys.open_to(ctx.get(), nonce, record, aad, wire.data(), message.size()));
            check(keys.equal(wire.data(), message.data(), message.size()));
            iv[0] = 3;
            check(!keys.seal_parts(ctx.get(), nonce, {message.data(), 2}, {message.data() + 2, 3},
                                   wire.data(), wire.size()));
            check(!keys.open_to(ctx.get(), nonce, record, {}, out.data(), out.size()) && out == message);
        }
    }

    auto verify_keys(nx_host_v1 const& host) noexcept -> void {
        auto* keys = nx_host_keys(&host);
        check(nx_key_services_has_detached(keys) && keys->host->crypto == host.crypto);
        auto short_table = *keys;
        short_table.size = offsetof(nx_key_services_v1, open_detached);
        check(nx_key_services_valid(&short_table) && !nx_key_services_has_detached(&short_table));
        short_table.size = offsetof(nx_key_services_v1, blake2b_256);
        check(nx_key_services_base_valid(&short_table) && !nx_key_services_valid(&short_table));
        short_table.size = offsetof(nx_key_services_v1, open_to);
        check(!nx_key_services_base_valid(&short_table));
        verify_aead(*keys);

        // RFC 5869 A.3, first 16 bytes.
        constexpr std::array<Byte, 16> expected{
            0x8d,0xa4,0xe7,0x75,0xa5,0x63,0xc1,0x8f,0x71,0x5f,0x80,0x2a,0x06,0x3c,0x5a,0x31
        };
        std::array<Byte, 16> out;
        std::array<Byte, 22> secret;
        secret.fill(0x0b);
        auto& api = *host.crypto;
        check(!api.hkdf_sha256(out.data(), out.size(), secret.data(), secret.size(), nullptr, 0, nullptr, 0));
        check(out == expected);
        check(api.hkdf_sha256(secret.data(), out.size(), secret.data(), secret.size(), nullptr, 0, nullptr, 0) < 0);
        api.cleanse(secret.data(), secret.size());
        check(std::ranges::all_of(secret, [](Byte b) { return b == 0; }));

        // The stream consumes borrowed inputs before the call returns.
        // Extending a clone must preserve the original snapshot.
        std::array<Byte, 20> prefix, whole, snapshot;
        nx_key_view key{out.data(), out.size()}, first{secret.data(), 4}, second{secret.data() + 4, 18};
        check(!keys->hmac(NX_SHA1, key, first, second, whole.data(), whole.size()));
        auto* state = keys->hmac_sha1(key);
        check(state && !keys->hmac_sha1_update(state, first, prefix.data()));
        out.fill(0);
        std::fill_n(secret.begin(), first.size, 1);
        auto* clone = keys->hmac_sha1_clone(state);
        check(clone && !keys->hmac_sha1_update(clone, second, snapshot.data()) && whole == snapshot);
        keys->hmac_sha1_destroy(clone);
        check(!keys->hmac_sha1_update(state, {}, snapshot.data()) && prefix == snapshot);
        keys->hmac_sha1_destroy(state);
    }

    struct Timers : Worker {
        using Worker::Worker;
        Id lookup{}, cancelled{}, post{}, stale{}, fresh{}, shutdown{};
        std::array<Id, 2> previous{};
        unsigned rounds{};

        auto prepare(nx_host_v1 const& host, Text mode) noexcept -> bool {
            if (mode != "server" || !host.secure_random || !host.monotonic_ms) return false;
            verify_keys(host);
            auto start = host.monotonic_ms();
            std::array<Byte, 16> sample;
            check(!host.secure_random(sample.data(), sample.size()) && !host.secure_random(nullptr, 0));
            check(host.secure_random(nullptr, 1) < 0 && host.monotonic_ms() >= start);
            return true;
        }

        static auto completed(void* context, Id task, Id epoch, int status, nx_ip_address const* addresses,
                              std::size_t count) noexcept -> void {
            auto& s = *static_cast<Timers*>(context);
            check(task && !s.drained && !s.rt.cancel(s.scope, task));
            if (task == s.lookup) {
                check(status == NX_TASK_OK && addresses && count && epoch == 1);
                check(std::ranges::any_of(std::span(addresses, count), [](nx_ip_address const& ip) {
                    if (ip.family == 4) return ip.bytes[0] == 127;
                    return ip.family == 6 && ip.bytes[15] == 1 &&
                        std::ranges::all_of(std::span(ip.bytes).first<15>(), [](Byte b) { return b == 0; });
                }));
                check(!(s.flags & 1));
                s.flags |= 1;
                return;
            }
            check(!addresses && !count);
            if (task == s.cancelled) {
                check(epoch == 1 && status == NX_TASK_CANCELLED && !(s.flags & 2));
                s.flags |= 2;
            } else if (task == s.post) {
                check(epoch == 1 && status == NX_TASK_OK && s.rounds < 512);
                if (++s.rounds == 512) {
                    s.flags |= 4;
                    return;
                }
                s.previous[s.rounds % 2] = task;
                s.post = s.rt.schedule(s.scope, epoch, 0, completed, &s);
                check(s.post && !s.rt.cancel(s.scope, s.previous[0]) && !s.rt.cancel(s.scope, s.previous[1]));
            } else if (task == s.stale) {
                check(epoch == 1 && status == NX_TASK_STALE && !(s.flags & 8));
                s.flags |= 8;
            } else if (task == s.fresh) {
                check(epoch == s.generation && status == NX_TASK_OK && !(s.flags & 16));
                s.flags |= 16;
            } else {
                check(task == s.shutdown && epoch == s.generation && s.stopping &&
                      status == NX_TASK_CANCELLED && !(s.flags & 32));
                s.flags |= 32;
            }
        }

        auto start() noexcept -> void {
            check(!rt.resolve(scope, generation, "bad..name", 9, 100, completed, this));
            check(!rt.resolve(scope, generation, "localhost", 9, 0, completed, this));
            check(!rt.schedule(scope, generation, 0, nullptr, this));
            lookup = rt.resolve(scope, generation, "localhost", 9, 3000, completed, this);
            cancelled = rt.resolve(scope, generation, "localhost", 9, 3000, completed, this);
            post = rt.schedule(scope, generation, 0, completed, this);
            stale = rt.schedule(scope, generation, 60000, completed, this);
            check(lookup && cancelled && post && stale);
            check(rt.cancel(scope, cancelled) && !rt.cancel(scope, cancelled) && !flags);
        }
        auto changed() noexcept -> void {
            check(!rt.schedule(scope, generation - 1, 1, completed, this));
            fresh = rt.schedule(scope, generation, 1, completed, this);
            shutdown = rt.schedule(scope, generation, 60000, completed, this);
            check(fresh && shutdown);
        }
        auto stop() noexcept -> void {
            check(!rt.schedule(scope, generation, 0, completed, this));
        }
        auto finish() noexcept -> void { check(flags == 63 && rounds == 512); }
    };
}

NX_PLUGIN_ENTRY(runtime) {
    using Runtime = fixture::Runtime<fixture::Timers>;
    static constexpr auto lifecycle = [] {
        auto life = Runtime::life;
#ifdef BAD_RUNTIME
        ++life.version;
#endif
        return life;
    }();
    static constexpr auto descriptor = [] {
        auto api = Runtime::descriptor("test-runtime", NX_OUTBOUND | NX_DATAGRAMS);
        api.lifecycle = &lifecycle;
        return api;
    }();
    return &descriptor;
}
