module;
#include "../../include/nexus/protocol_keyed.h"

export module relay.plugin_keys;
import std;
import blake3;
import boringssl;
import crypto;
import relay.plugin_aead;
#ifdef MCPP_FEATURE_PLUGIN_SIGNING
import relay.plugin_signing;
#endif
#ifdef MCPP_FEATURE_PLUGIN_CHACHA20_PACKETS
import relay.plugin_chacha20;
#endif
import crypto.mlkem;
import platform.ip_address;
import platform.linux_random;
import platform.wall_clock;
import relay.module_loader;
import utility;

namespace relay::plugin::key_detail {
    auto secure_random(Byte* out, Size size) noexcept -> int {
        if (!size) return 0;
        if (!valid(out, size)) return -1;
        return platform::secure_random(std::as_writable_bytes(std::span(out, size))) ? 0 : -1;
    }

    auto monotonic_ms() noexcept -> std::uint64_t {
        using namespace std::chrono;
        return static_cast<std::uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
    }

    auto monotonic_ns() noexcept -> std::int64_t {
        using namespace std::chrono;
        return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
    }

    auto unique_id(std::uint64_t* out) noexcept -> int {
        if (!out) return -1;
        // One random starting point per process. No other state is published
        // with the seed, so concurrent first users only need one relaxed CAS.
        static std::atomic<std::uint64_t> base{0}, offset{0};
        auto seed = base.load(std::memory_order_relaxed);
        if (!seed) {
            std::uint64_t candidate;
            if (secure_random(reinterpret_cast<Byte*>(&candidate), sizeof(candidate)) || !candidate) return -1;
            if (base.compare_exchange_strong(seed, candidate, std::memory_order_relaxed)) seed = candidate;
        }
        auto next = offset.load(std::memory_order_relaxed);
        do {
            if (next == UINT64_MAX) return -1;
        } while (!offset.compare_exchange_weak(next, next + 1, std::memory_order_relaxed));
        *out = seed + next;
        return 0;
    }

    auto equal(Byte const* a, Byte const* b, Size size) noexcept -> int {
        return valid(a, size) && valid(b, size) && crypto::constant_time_equal({a, size}, {b, size});
    }

    auto cleanse(Byte* data, Size size) noexcept -> void {
        if (size && valid(data, size)) crypto::cleanse({data, size});
    }

    auto derive(Byte* out, Size length, Byte const* secret, Size secret_size,
                Byte const* salt, Size salt_size, Byte const* info, Size info_size) noexcept -> int {
        if (!length || length > 255 * 32 || !valid(out, length) ||
            !disjoint(out, length, {secret, secret_size}) || !disjoint(out, length, {salt, salt_size}) ||
            !disjoint(out, length, {info, info_size})) return -1;
        if (boringssl::HKDF(out, length, boringssl::EVP_sha256(), secret, secret_size,
                            salt, salt_size, info, info_size)) return 0;
        boringssl::ERR_clear_error();
        crypto::cleanse({out, length});
        return -1;
    }

    auto tls10_prf(nx_key_view secret, nx_key_view label, nx_key_view seed,
                   Byte* output, Size size) noexcept -> int {
        if (!secret.size || !size || !valid(output, size) || !disjoint(output, size, secret) ||
            !disjoint(output, size, label) || !disjoint(output, size, seed)) return -1;
        if (boringssl::CRYPTO_tls1_prf(boringssl::EVP_md5_sha1(), output, size, secret.data, secret.size,
                                      label.data, label.size, seed.data, seed.size, nullptr, 0)) return 0;
        boringssl::ERR_clear_error();
        crypto::cleanse({output, size});
        return -1;
    }

    struct BlockKey {
        boringssl::AES_KEY schedule;
        bool encrypt;
        ~BlockKey() { boringssl::OPENSSL_cleanse(&schedule, sizeof(schedule)); }

        auto init(Byte const* key, Size size, bool seal) noexcept -> bool {
            encrypt = seal;
            auto bits = static_cast<unsigned>(size * 8);
            return !(seal ? boringssl::AES_set_encrypt_key(key, bits, &schedule)
                          : boringssl::AES_set_decrypt_key(key, bits, &schedule));
        }
    };

    auto valid_aes_key(Byte const* key, Size size) noexcept -> bool {
        return (size == 16 || size == 24 || size == 32) && valid(key, size);
    }

    auto aes(Byte const* key, Size size, int encrypt) noexcept -> nx_block_key* {
        if (!valid_aes_key(key, size) || (encrypt != 0 && encrypt != 1)) return nullptr;
        auto* ctx = new (std::nothrow) BlockKey;
        if (!ctx || !ctx->init(key, size, encrypt != 0)) {
            delete ctx;
            return nullptr;
        }
        return reinterpret_cast<nx_block_key*>(ctx);
    }

    auto destroy_aes(nx_block_key* key) noexcept -> void {
        delete reinterpret_cast<BlockKey*>(key);
    }

    auto block(nx_block_key const* key, Byte const* input, Byte* output) noexcept -> int {
        if (!key || !input || !output) return -1;
        auto const* ctx = reinterpret_cast<BlockKey const*>(key);
        if (ctx->encrypt) boringssl::AES_encrypt(input, output, &ctx->schedule);
        else boringssl::AES_decrypt(input, output, &ctx->schedule);
        return 0;
    }

    auto aes_ctr(Byte const* key, Size key_size, Byte const* iv, nx_key_view data, Byte* output) noexcept -> int {
        if (!valid_aes_key(key, key_size) || !iv || !valid(data) || !valid(output, data.size)) return -1;
        if (!data.size) return 0;
        auto dst = reinterpret_cast<std::uintptr_t>(output), src = reinterpret_cast<std::uintptr_t>(data.data);
        if (src != dst && (dst < src ? src - dst : dst - src) < data.size) return -1;
        BlockKey ctx;
        if (!ctx.init(key, key_size, true)) return -1;
        std::array<Byte, 16> counter, stream{};
        std::memcpy(counter.data(), iv, counter.size());
        unsigned offset = 0;
        boringssl::AES_ctr128_encrypt(data.data, output, data.size, &ctx.schedule,
                                      counter.data(), stream.data(), &offset);
        crypto::cleanse(stream);
        return 0;
    }

    auto blake3_parts(char const* context, Size context_size, nx_key_view first, nx_key_view second,
                      Byte* output, Size size) noexcept -> int {
        if (!valid(context, context_size) || !valid(first) || !valid(second) || !size || !valid(output, size))
            return -1;
        blake3::blake3_hasher hash;
        if (context_size) blake3::blake3_hasher_init_derive_key_raw(&hash, context, context_size);
        else blake3::blake3_hasher_init(&hash);
        if (first.size) blake3::blake3_hasher_update(&hash, first.data, first.size);
        if (second.size) blake3::blake3_hasher_update(&hash, second.data, second.size);
        blake3::blake3_hasher_finalize(&hash, output, size);
        boringssl::OPENSSL_cleanse(&hash, sizeof(hash));
        return 0;
    }

    auto blake2b_256(nx_key_view first, nx_key_view second, Byte* output) noexcept -> int {
        if (!output || !valid(first) || !valid(second)) return -1;
        crypto::blake2b_256_parts(std::span<Byte, 32>(output, 32), bytes(first), bytes(second));
        return 0;
    }

    auto siphash24(Byte const* key, nx_key_view data, std::uint64_t* output) noexcept -> int {
        if (!key || !output || !valid(data)) return -1;
        utility::SipHash24 hash(std::span<Byte const, 16>(key, 16));
        hash.mix_bytes(bytes(data));
        *output = hash.finish();
        boringssl::OPENSSL_cleanse(&hash, sizeof(hash));
        return 0;
    }

    auto md5_fingerprint(nx_key_view input, Byte* output) noexcept -> int {
        if (!output || !valid(input)) return -1;
        auto value = crypto::md5_fingerprint(bytes(input));
        if (!value) return -1;
        std::memcpy(output, value->data(), value->size());
        return 0;
    }

    auto digest_type(std::uint32_t algorithm) noexcept -> boringssl::EVP_MD const* {
        switch (algorithm) {
        case NX_SHA1: return boringssl::EVP_sha1();
        case NX_SHA224: return boringssl::EVP_sha224();
        case NX_SHA256: return boringssl::EVP_sha256();
        case NX_SHA384: return boringssl::EVP_sha384();
        case NX_SHA512: return boringssl::EVP_sha512();
        default: return nullptr;
        }
    }

    auto digest(std::uint32_t algorithm, nx_key_view first, nx_key_view second,
                Byte* output, Size size) noexcept -> int {
        using namespace boringssl;
        auto* md = digest_type(algorithm);
        if (!md || size != EVP_MD_size(md) || !valid(output, size) || !valid(first) || !valid(second))
            return -1;
        ScopedEVP_MD_CTX ctx;
        unsigned length = 0;
        if (EVP_DigestInit_ex(ctx.get(), md, nullptr) &&
            (!first.size || EVP_DigestUpdate(ctx.get(), first.data, first.size)) &&
            (!second.size || EVP_DigestUpdate(ctx.get(), second.data, second.size)) &&
            EVP_DigestFinal_ex(ctx.get(), output, &length) && length == size) return 0;
        ERR_clear_error();
        crypto::cleanse({output, size});
        return -1;
    }

    auto hmac_parts(std::uint32_t algorithm, nx_key_view key, nx_key_view const* parts, Size count,
                    Byte* output, Size size) noexcept -> int {
        using namespace boringssl;
        auto* md = digest_type(algorithm);
        if (!md || size != EVP_MD_size(md) || !valid(output, size) || !valid(key) ||
            count > 16 || (!parts && count)) return -1;
        auto input = std::span(parts, count);
        if (!std::ranges::all_of(input, [](nx_key_view view) { return valid(view); })) return -1;
        ScopedHMAC_CTX ctx;
        constexpr Byte empty = 0;
        unsigned length = 0;
        if (HMAC_Init_ex(ctx.get(), key.size ? key.data : &empty, key.size, md, nullptr) &&
            std::ranges::all_of(input, [&](nx_key_view part) {
                return !part.size || HMAC_Update(ctx.get(), part.data, part.size);
            }) && HMAC_Final(ctx.get(), output, &length) && length == size) return 0;
        ERR_clear_error();
        crypto::cleanse({output, size});
        return -1;
    }

    auto hmac(std::uint32_t algorithm, nx_key_view key, nx_key_view first, nx_key_view second,
              Byte* output, Size size) noexcept -> int {
        std::array parts{first, second};
        return hmac_parts(algorithm, key, parts.data(), parts.size(), output, size);
    }

    // Keep a single backend allocation per stream and clone. Snapshots use
    // stack storage so records never allocate a wrapper or a digest vector.
    auto hmac_sha1(nx_key_view key) noexcept -> nx_hmac_sha1* {
        using namespace boringssl;
        if (!valid(key)) return nullptr;
        constexpr Byte empty = 0;
        auto* ctx = HMAC_CTX_new();
        if (!ctx || !HMAC_Init_ex(ctx, key.size ? key.data : &empty, key.size, EVP_sha1(), nullptr)) {
            HMAC_CTX_free(ctx);
            ERR_clear_error();
            return nullptr;
        }
        return reinterpret_cast<nx_hmac_sha1*>(ctx);
    }

    auto hmac_sha1_clone(nx_hmac_sha1 const* state) noexcept -> nx_hmac_sha1* {
        using namespace boringssl;
        if (!state) return nullptr;
        auto* ctx = HMAC_CTX_new();
        if (!ctx || !HMAC_CTX_copy_ex(ctx, reinterpret_cast<HMAC_CTX const*>(state))) {
            HMAC_CTX_free(ctx);
            ERR_clear_error();
            return nullptr;
        }
        return reinterpret_cast<nx_hmac_sha1*>(ctx);
    }

    auto hmac_sha1_update(nx_hmac_sha1* state, nx_key_view data, Byte* snapshot) noexcept -> int {
        using namespace boringssl;
        if (!state || !valid(data)) return -1;
        auto* ctx = reinterpret_cast<HMAC_CTX*>(state);
        if (!data.size || HMAC_Update(ctx, data.data, data.size)) {
            if (!snapshot) return 0;
            ScopedHMAC_CTX copy;
            unsigned length = 0;
            if (HMAC_CTX_copy_ex(copy.get(), ctx) && HMAC_Final(copy.get(), snapshot, &length) && length == 20)
                return 0;
        }
        ERR_clear_error();
        if (snapshot) crypto::cleanse({snapshot, 20});
        return -1;
    }

    auto hmac_sha1_destroy(nx_hmac_sha1* state) noexcept -> void {
        boringssl::HMAC_CTX_free(reinterpret_cast<boringssl::HMAC_CTX*>(state));
    }

    auto poly1305(Byte const* key, nx_key_view data, Byte* tag) noexcept -> int {
        if (!key || !tag || !valid(data)) return -1;
        crypto::poly1305_to(std::span<Byte, 16>(tag, 16), std::span<Byte const, 32>(key, 32), bytes(data));
        return 0;
    }

    auto x25519_public(Byte const* private_key, Byte* public_key) noexcept -> int {
        if (!private_key || !public_key) return -1;
        boringssl::X25519_public_from_private(public_key, private_key);
        return 0;
    }

    auto x25519(Byte const* private_key, Byte const* peer, Byte* shared) noexcept -> int {
        if (!private_key || !peer || !shared) return -1;
        if (boringssl::X25519(shared, private_key, peer)) return 0;
        crypto::cleanse({shared, 32});
        return -1;
    }

    auto mlkem768_private_from_seed(Byte const* seed) noexcept -> nx_mlkem* {
        if (!seed) return nullptr;
        auto key = crypto::Mlkem768Private::from_seed({seed, 64});
        if (!key) return nullptr;
        return reinterpret_cast<nx_mlkem*>(new (std::nothrow) crypto::Mlkem768Private(std::move(*key)));
    }

    auto mlkem768_destroy(nx_mlkem* key) noexcept -> void {
        delete reinterpret_cast<crypto::Mlkem768Private*>(key);
    }

    auto mlkem768_public_key(nx_mlkem const* key, Byte* public_key) noexcept -> int {
        if (!key || !public_key) return -1;
        auto result = reinterpret_cast<crypto::Mlkem768Private const*>(key)->public_key();
        if (!result) return -1;
        std::memcpy(public_key, result->data(), result->size());
        return 0;
    }

    auto mlkem768_encapsulate(Byte const* public_key, Byte* ciphertext, Byte* shared) noexcept -> int {
        if (!public_key || !ciphertext || !shared) return -1;
        auto result = crypto::mlkem768_encapsulate({public_key, 1184});
        if (!result) return -1;
        std::memcpy(ciphertext, result->ciphertext.data(), result->ciphertext.size());
        std::memcpy(shared, result->secret.view().data(), result->secret.view().size());
        return 0;
    }

    auto mlkem768_decapsulate(nx_mlkem const* key, Byte const* ciphertext, Byte* shared) noexcept -> int {
        if (!key || !ciphertext || !shared) return -1;
        auto result = reinterpret_cast<crypto::Mlkem768Private const*>(key)->decapsulate({ciphertext, 1088});
        if (!result) return -1;
        std::memcpy(shared, result->view().data(), result->view().size());
        return 0;
    }

    auto parse_ip(char const* text, Size size, Byte* output) noexcept -> int {
        if (!output || !size || !valid(text, size)) return -1;
        auto ip = platform::parse_ip_address({text, size});
        if (!ip) return -1;
        std::memcpy(output, ip->bytes.data(), ip->size);
        return ip->size == 4 ? 4 : 6;
    }

    auto format_ip(Byte family, Byte const* address, char* text, Size capacity) noexcept -> int {
        if (!address || (family != 4 && family != 6) || !capacity || !valid(text, capacity)) return -1;
        try {
            auto ip = platform::format_ip_address({address, family == 4 ? 4u : 16u});
            if (!ip || ip->size() >= capacity) return -1;
            std::memcpy(text, ip->c_str(), ip->size() + 1);
            return static_cast<int>(ip->size());
        } catch (...) { return -1; }
    }

    // Constant initialization also works below the relay runtime. The key
    // table always points at the process-wide host, even for hosts carrying
    // separate authentication state or worker callbacks.
    struct Tables {
        nx_crypto_v1 crypto_api{
            .version = NX_CRYPTO_ABI,
            .size = sizeof(nx_crypto_v1),
            .create = create_key,
            .destroy = destroy_key,
            .seal = transform<true>,
            .open = transform<false>,
            .hkdf_sha256 = derive,
            .cleanse = cleanse,
        };
        nx_host_v1 host{
            .version = NX_HOST_ABI,
            .size = sizeof(nx_host_v1),
            .monotonic_ms = monotonic_ms,
            .secure_random = secure_random,
            .crypto = &crypto_api,
            .runtime = nullptr,
            .auth = nullptr,
            .record_abi = NX_RECORD_ABI,
            .keys = &keys,
            .dependency = relay::module_dependency,
        };
        nx_key_services_v1 keys{
            .version = NX_KEY_SERVICES_ABI,
            .size = sizeof(nx_key_services_v1),
            .host = &host,
            .wall_seconds = +[]() noexcept { return platform::WallClock::seconds(); },
            .monotonic_ns = monotonic_ns,
            .unique_id = unique_id,
            .equal = equal,
            .blake3 = blake3_parts,
            .aes = aes,
            .destroy_aes = destroy_aes,
            .block = block,
            .seal_parts = seal_parts,
            .seal_to = transform_to<true>,
            .open_to = transform_to<false>,
            .blake2b_256 = blake2b_256,
            .siphash24 = siphash24,
            .md5_fingerprint = md5_fingerprint,
            .digest = digest,
            .hmac = hmac,
            .hmac_sha1 = hmac_sha1,
            .hmac_sha1_clone = hmac_sha1_clone,
            .hmac_sha1_update = hmac_sha1_update,
            .hmac_sha1_destroy = hmac_sha1_destroy,
            .poly1305 = poly1305,
            .x25519_public = x25519_public,
            .x25519 = x25519,
            .mlkem768_private_from_seed = mlkem768_private_from_seed,
            .mlkem768_destroy = mlkem768_destroy,
            .mlkem768_public_key = mlkem768_public_key,
            .mlkem768_encapsulate = mlkem768_encapsulate,
            .mlkem768_decapsulate = mlkem768_decapsulate,
            .parse_ip = parse_ip,
            .format_ip = format_ip,
            .aes_ctr = aes_ctr,
            .tls10_prf = tls10_prf,
            .seal_detached = detached<true>,
            .open_detached = detached<false>,
#ifdef MCPP_FEATURE_PLUGIN_SIGNING
            .signing = &signing_services,
#endif
#ifdef MCPP_FEATURE_PLUGIN_CHACHA20_PACKETS
            .openssh_chacha20_poly1305 = &chacha20_packets,
#endif
            .wall_context = nullptr,
            .read_wall_seconds = nullptr,
        };
    };

    inline constexpr Tables tables;
}

export namespace relay::plugin {
    [[nodiscard]] constexpr auto base_services(nx_runtime_v1 const* runtime = nullptr) noexcept -> nx_host_v1 {
        auto host = key_detail::tables.host;
        host.runtime = runtime;
        return host;
    }

    [[nodiscard]] constexpr auto hmac_segments() noexcept { return &key_detail::hmac_parts; }

    [[nodiscard]] constexpr auto key_services() noexcept -> nx_key_services_v1 const* {
        return &key_detail::tables.keys;
    }

    // The protocol may retain this table until its configuration is released.
    // Without a correction provider, use the shared immutable table directly.
    class KeyClock {
        std::shared_ptr<platform::WallClock> clock_;
        nx_key_services_v1 table_ = *key_services();
    public:
        explicit KeyClock(std::shared_ptr<platform::WallClock> clock) noexcept : clock_(std::move(clock)) {
            table_.wall_context = clock_.get();
            table_.read_wall_seconds = [](void const* context) noexcept {
                return platform::WallClock::seconds(static_cast<platform::WallClock const*>(context));
            };
        }
        auto table() const noexcept -> nx_key_services_v1 const* { return &table_; }
    };
}
