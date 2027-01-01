#pragma once
#include "openconnect_test_io.hpp"

namespace oc_test {
    struct SecretFile {
        std::filesystem::path dir;
        std::string path, counter;
        explicit SecretFile(std::string_view contents)
            : dir(std::filesystem::canonical(std::filesystem::temp_directory_path()) /
                  ("nexus-token-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))),
              path((dir / "token.sec").string()), counter(path + ".hotp.counter") {
            expect(std::filesystem::create_directory(dir), "create temporary token directory");
            expect(rulefile::publish_new_file(path, contents).has_value(), "write token");
        }
        SecretFile(SecretFile const&) = delete;
        auto operator=(SecretFile const&) -> SecretFile& = delete;
        ~SecretFile() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }

        [[nodiscard]] auto option(this SecretFile const& self, relay::plugin::Options& options) -> nx_option_value {
            nx_option_value value{.kind = NX_OPTION_STRING, .file = options.add_file(self.path)};
            value.text = {self.path.data(), self.path.size()};
            return value;
        }

        [[nodiscard]] auto load(this SecretFile const& self, Token& token, std::string_view mode = "hotp") -> bool {
            relay::plugin::Options options;
            auto file = self.option(options);
            return token.configure(*options.get(), file, mode).has_value();
        }

        [[nodiscard]] auto persisted(this SecretFile const& self) -> std::uint64_t {
            auto input = rulefile::read_private_file(self.counter);
            expect(input.has_value(), "counter is private and readable");
            auto value = number<std::uint64_t>(trim(std::string_view(input->bytes().data(), input->bytes().size())));
            expect(value.has_value(), "counter is numeric");
            return *value;
        }
    };

    // The configuration owns the counter, independent of temporary options.
    struct Counter {
        nx_counter_v1 api{};
        Counter(SecretFile const& secret, std::uint64_t initial) {
            relay::plugin::Options options;
            auto file = secret.option(options);
            expect(nx_options_counter(options.get(), &file, "hotp", initial, &api) == 0, "open counter");
        }
        Counter(Counter const&) = delete;
        auto operator=(Counter const&) -> Counter& = delete;
        ~Counter() { api.release(api.context); }

        [[nodiscard]] auto next(this Counter const& self) -> std::uint64_t {
            auto end = std::chrono::steady_clock::now() + std::chrono::seconds(15);
            for (;;) {
                std::uint64_t current{};
                auto status = self.api.try_next(self.api.context, &current);
                if (status == 0) return current;
                expect(status == 1 && std::chrono::steady_clock::now() < end, "concurrent counter advance");
                std::this_thread::yield();
            }
        }
    };

    inline constexpr std::string_view base32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    inline constexpr std::array<std::string_view, 10> hotp_codes{
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
    };
    inline thread_local std::int64_t unix_time{};

    inline auto totp(std::string_view contents, std::int64_t seconds) -> std::optional<std::string> {
        auto keys = *relay::plugin::key_services();
        unix_time = seconds;
        keys.wall_seconds = [] { return unix_time; };
        Token token(keys);
        relay::plugin::Options options;
        auto const index = options.add_file("/unit/token.sec");
        auto view = *options.get();
        view.context = &contents;
        view.read_file = [](void* ctx, std::size_t index, nx_option_text* out) -> int {
            if (index) return -1;
            auto const input = *static_cast<std::string_view*>(ctx);
            *out = {input.data(), input.size()};
            return 0;
        };
        nx_option_value file{.kind = NX_OPTION_STRING, .file = index};
        if (!token.configure(view, file, "totp")) return {};
        std::array<char, 8> code;
        auto got = token.generate(code);
        if (!got) return {};
        expect(std::ranges::all_of(*got, [](char c) { return c >= '0' && c <= '9'; }), "token contains only digits");
        return std::string(*got);
    }

    inline auto rfc4226() -> void {
        auto const& keys = *relay::plugin::key_services();
        SecretFile secret(base32);
        std::array<char, 8> digits;
        for (std::size_t start : {0u, 5u, 6u}) {
            Token token(keys);
            expect(secret.load(token), "load RFC 4226 secret");
            if (start == 0) expect(!std::filesystem::exists(secret.counter), "opening does not advance the counter");
            auto end = start == 0 ? 5 : start == 5 ? 6 : hotp_codes.size();
            for (auto i = start; i < end; ++i) {
                auto code = token.generate(digits);
                expect(code && *code == hotp_codes[i] && secret.persisted() == i + 1,
                       "RFC 4226 after token reload");
            }
        }
        SecretFile hex("# comment\nsecret=hex:3132333435363738393031323334353637383930\nhash=sha1\ndigits=6\ncounter=4\n");
        Token from_hex(keys);
        expect(hex.load(from_hex) && from_hex.generate(digits) == hotp_codes[4], "hex secret and initial counter");
        SecretFile exhausted("secret=GEZDGNBVGY3TQOJQ\ncounter=18446744073709551615\n");
        Token invalid(keys);
        expect(!exhausted.load(invalid), "reject exhausted initial HOTP counter");
        SecretFile last("secret=GEZDGNBVGY3TQOJQ\ncounter=18446744073709551614\n");
        Token end(keys);
        expect(last.load(end) && end.generate(digits) && !end.generate(digits) &&
               last.persisted() == std::numeric_limits<std::uint64_t>::max(), "counter exhaustion cannot wrap");
    }

    inline auto rfc6238() -> void {
        struct Vector {
            std::int64_t time;
            std::array<std::string_view, 3> codes;
        };
        constexpr Vector samples[]{
            {59, {"94287082", "46119246", "90693936"}},
            {1111111109, {"07081804", "68084774", "25091201"}},
            {1111111111, {"14050471", "67062674", "99943326"}},
            {1234567890, {"89005924", "91819424", "93441116"}},
            {2000000000, {"69279037", "90698825", "38618901"}},
            {20000000000ll, {"65353130", "77737706", "47863826"}},
        };
        constexpr std::string_view seed = "1234567890123456789012345678901234567890123456789012345678901234";
        constexpr unsigned lengths[]{20, 32, 64};
        constexpr std::string_view hashes[]{"SHA1", "SHA256", "SHA512"};
        for (std::size_t i = 0; i < std::size(lengths); ++i) {
            std::string config = "secret=hex:";
            append_hex(config, bytes(seed.substr(0, lengths[i])));
            config.append("\ndigits=8\nalgorithm=").append(hashes[i]);
            for (auto const& sample : samples)
                expect(totp(config, sample.time) == sample.codes[i], "RFC 6238 TOTP vector");
        }
        expect(!totp(base32, -1), "negative wall clock rejected");
        expect(totp("gezd-gnbv gy3t qojq gezd gnbv gy3t qojq\n", 0) == hotp_codes[0], "Base32 separators");
        for (auto input : {"", "INVALID!@#", "GEZD==GNBV", "MZXW6==", "MZXW7===", "A=======", "ABC=====",
                           "ABCDEF==", "gezd-gnbv gy3t qojq gezd gnbv gy3t qojq==",
                           "secret=GEZDGNBV\ndigits=5", "secret=GEZDGNBV\ndigits=9", "secret=GEZDGNBV\nperiod=0",
                           "otpauth://hotp/Corp:alice?secret=GEZDGNBVGY3TQOJQ&counter=1"})
            expect(!totp(input, 0), "reject malformed secret, padding or mode");
        expect(totp("mzxw6yq=", 0) == totp("hex:666f6f62", 0) && totp("mzxw6yq=", 0).has_value(),
               "Base32 one pad");
        expect(totp("MZXW6===", 0) == totp("hex:666f6f", 0) && totp("MZXW6===", 0).has_value(),
               "Base32 three pads");
        auto uri = totp("otpauth://totp/Corp:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60", 90);
        expect(uri && uri->size() == 8 && uri == totp(std::string("secret=").append(base32).append("\nhash=SHA256\ndigits=8"), 30),
               "parse otpauth URI algorithm, digits, period");
    }

    inline auto counter_locking() -> void {
        SecretFile secret(base32);
        Counter counter(secret, 7);
        {
            auto lock = rulefile::acquire_exclusive_file_lock(secret.counter + ".lock");
            expect(lock.has_value(), "hold exclusive HOTP lock");
            std::uint64_t current{};
            auto start = std::chrono::steady_clock::now();
            auto status = counter.api.try_next(counter.api.context, &current);
            expect(status == 1 && std::chrono::steady_clock::now() - start < std::chrono::milliseconds(200) &&
                   !std::filesystem::exists(secret.counter), "lock contention returns promptly without advancing");
        }
        expect(counter.next() == 7 && secret.persisted() == 8, "released lock allows counter advance");
        SecretFile shared(base32);
        constexpr std::size_t threads = 4, iterations = 25;
        std::array<std::uint64_t, threads * iterations> issued{};
        std::barrier start(static_cast<std::ptrdiff_t>(threads));
        {
            std::vector<std::jthread> workers;
            for (std::size_t i = 0; i < threads; ++i) workers.emplace_back([&, i] {
                Counter cursor(shared, 0);
                start.arrive_and_wait();
                for (std::size_t j = 0; j < iterations; ++j) issued[i * iterations + j] = cursor.next();
            });
        }
        std::ranges::sort(issued);
        for (std::size_t i = 0; i < issued.size(); ++i) expect(issued[i] == i, "unique monotonic shared counter");
        expect(shared.persisted() == issued.size(), "all counter reservations persisted");
    }

    inline auto challenge_retry() -> void {
        SecretFile secret(base32);
        Fixture f;
        f.profile.cookie.clear();
        f.profile.username = "alice";
        f.profile.password = "test";
        f.profile.dtls = false;
        expect(secret.load(f.profile.token), "configure challenge token");
        Worker worker(f.profile, f.host, 1);
        std::uint64_t next{};
        expect(worker.poll(1000, next) == 0 && f.dial.done, "authentication begins with a TLS dial");
        f.connected();
        auto wire = [&] {
            return std::string_view(reinterpret_cast<char const*>(f.write_tls.output.data()), f.write_tls.output.size());
        };
        expect(wire().contains("type=\"init\"") && !wire().contains("<password>"), "init carries no password");
        f.write_tls.written();
        auto respond = [&](std::string_view xml) {
            auto message = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", xml.size(), xml);
            f.read_tls.deliver(bytes(message));
        };
        {
            auto lock = rulefile::acquire_exclusive_file_lock(secret.counter + ".lock");
            expect(lock.has_value(), "hold counter lock during authentication");
            respond("<config-auth><opaque><nonce>x</nonce></opaque><auth id='main'><form>"
                    "<input name='secondary_password'/></form></auth></config-auth>");
            expect(f.timer.done && f.delay == 5 && !f.dial.done, "counter contention schedules a deferred retry");
            f.clock_ms += f.delay;
            f.timer.complete(NX_TASK_OK);
            expect(f.timer.done && f.delay == 10 && !std::filesystem::exists(secret.counter),
                   "retry backs off without consuming an OTP");
        }
        f.clock_ms += f.delay;
        f.timer.complete(NX_TASK_OK);
        expect(f.dial.done && secret.persisted() == 1, "reserve one code before sending the challenge reply");
        f.connected();
        expect(wire().contains("<opaque><nonce>x</nonce></opaque>") &&
               wire().contains("<secondary_password>755224</secondary_password>") &&
               wire().contains("<password>test</password>"), "challenge reply contains primary and secondary credentials");
        f.write_tls.written();
        respond("<config-auth type='complete'><session-token>unit-cookie</session-token></config-auth>");
        f.connected();
        expect(wire().starts_with("CONNECT ") && wire().contains("Cookie: webvpn=unit-cookie") &&
               !wire().contains("755224"), "CONNECT uses only the issued session cookie");
        f.write_tls.written();
        f.read_tls.deliver(bytes("HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.91.0.2\r\n\r\n"));
        expect(f.revision == 1 && f.read_tls.done && !f.failed && secret.persisted() == 1,
               "authenticated session starts after exactly one reservation");
        worker.stop();
        f.drain();
    }
}
