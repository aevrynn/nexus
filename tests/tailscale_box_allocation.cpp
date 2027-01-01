import std;
import plugin.sdk.box;
import relay.plugin_keys;
namespace b = nexus::box;
namespace {
    std::atomic<std::size_t> allocations=0;
    auto allocate(std::size_t size,std::size_t alignment=0) -> void* {
        ++allocations;
        size=std::max(std::size_t{1},size);
        if (alignment && size>std::numeric_limits<std::size_t>::max()-(alignment-1)) throw std::bad_alloc();
        auto result=alignment ? std::aligned_alloc(alignment,((size+alignment-1)/alignment)*alignment) : std::malloc(size);
        if (!result) throw std::bad_alloc();
        return result;
    }

    template<std::size_t N>
    consteval auto hex(char const (&input)[N]) {
        static_assert(N % 2 == 1);
        auto digit = [](char c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            throw "invalid hex";
        };
        std::array<std::uint8_t, N / 2> result{};
        for (std::size_t i = 0; i != result.size(); ++i)
            result[i] = static_cast<std::uint8_t>(16 * digit(input[2 * i]) + digit(input[2 * i + 1]));
        return result;
    }

    // NaCl secretbox test vector, with the legacy zero padding removed.
    auto known_answer() -> bool {
        constexpr auto raw = hex("1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389");
        constexpr auto nonce = hex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37");
        constexpr auto message = hex(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc"
            "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31"
            "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde"
            "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f937763848645e0705");
        constexpr auto expected = hex(
            "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce"
            "48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972"
            "71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae"
            "90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3"
            "7973f622a43d14a6599b1f654cb45a74e355a5");
        static_assert(message.size() + b::tag_size == expected.size());
        auto key = b::SharedKey::from_secretbox_key(*relay::plugin::key_services(), raw);
        std::array<std::uint8_t, expected.size()> out;
        std::array<std::uint8_t, message.size()> plain;
        return key && key->seal_to(out, nonce, message) == out.size() && out == expected &&
               key->open_to(plain, nonce, expected) == plain.size() && plain == message;
    }
}
auto operator new(std::size_t size) -> void* {return allocate(size);}
auto operator new[](std::size_t size) -> void* {return allocate(size);}
auto operator new(std::size_t size,std::align_val_t alignment) -> void* {return allocate(size,static_cast<std::size_t>(alignment));}
auto operator new[](std::size_t size,std::align_val_t alignment) -> void* {return allocate(size,static_cast<std::size_t>(alignment));}
auto operator delete(void* pointer) noexcept -> void {std::free(pointer);}
auto operator delete[](void* pointer) noexcept -> void {std::free(pointer);}
auto operator delete(void* pointer,std::size_t) noexcept -> void {std::free(pointer);}
auto operator delete[](void* pointer,std::size_t) noexcept -> void {std::free(pointer);}
auto operator delete(void* pointer,std::align_val_t) noexcept -> void {std::free(pointer);}
auto operator delete[](void* pointer,std::align_val_t) noexcept -> void {std::free(pointer);}
auto operator delete(void* pointer,std::size_t,std::align_val_t) noexcept -> void {std::free(pointer);}
auto operator delete[](void* pointer,std::size_t,std::align_val_t) noexcept -> void {std::free(pointer);}
auto main() -> int {
    std::vector<std::uint8_t> plain(b::max_message_size),sealed(plain.size()+16),opened(plain.size());
    for (std::size_t i=0;i<plain.size();++i) plain[i]=static_cast<std::uint8_t>(i);
    std::array<std::uint8_t,32> raw{};std::array<std::uint8_t,24> nonce{};
    for (unsigned i=0;i<raw.size();++i) raw[i]=static_cast<std::uint8_t>(i);
    auto const& services = *relay::plugin::key_services();
    auto before=allocations.load();
    {
        if (!known_answer()) return 8;
        auto created=b::SharedKey::from_secretbox_key(services, raw);if (!created) return 1;
        auto key=std::move(*created);if (created->valid() || !key.valid()) return 2;
        for (std::size_t size:{0u,1u,31u,32u,33u,63u,64u,65u,1024u,1048576u}) {
            nonce[0]=static_cast<std::uint8_t>(size);nonce[1]=static_cast<std::uint8_t>(size>>8);nonce[2]=static_cast<std::uint8_t>(size>>16);
            auto input=std::span(plain).first(size),output=std::span(sealed).first(size+16),clear=std::span(opened).first(size);
            auto encrypted=key.seal_to(output,nonce,input);
            if (!encrypted || *encrypted!=size+16) return 3;
            auto decrypted=key.open_to(clear,nonce,output);
            if (!decrypted || *decrypted!=size || !std::ranges::equal(clear,input)) return 4;
            std::ranges::fill(clear, 0xaa);
            output[0]^=1;
            auto rejected = key.open_to(clear, nonce, output);
            if (rejected != std::unexpected(b::Error::authentication) ||
                !std::ranges::all_of(clear, [](auto byte) { return byte == 0xaa; })) return 5;
        }
        if (key.open_to(sealed, nonce, sealed) != std::unexpected(b::Error::overlap) ||
            key.seal_to(sealed, nonce, std::span(sealed).first(1)) != std::unexpected(b::Error::overlap) ||
            key.open_to(plain, nonce, std::span(sealed).first(15)) != std::unexpected(b::Error::invalid_length) ||
            key.seal_to(plain, nonce, plain) != std::unexpected(b::Error::capacity) ||
            key.seal_to(sealed, std::span(nonce).first(23), plain) != std::unexpected(b::Error::invalid_nonce)) return 9;
        key.clear();if (key.valid()) return 6;
    }
    if (allocations.load()!=before) return 7;
    std::println("NaCl caller-span secretbox construct/move/clear, seal/open and bad-tag paths use zero ordinary/aligned C++ allocations");
    std::cout<<"sizeof(SharedKey)="<<sizeof(b::SharedKey)<<'\n';
}

