#include "../include/nexus/protocol_admission.h"
import std;
import net.datagram_frame;
import crypto;
import crypto.secret_key_table;
#include "support/trojan_credentials.hpp"

auto main() -> int {
    constexpr std::string_view text="password";
    auto first=trojan::PasswordKey::from_password({reinterpret_cast<std::uint8_t const*>(text.data()),text.size()});
    if (!first) return 1;
    constexpr std::string_view expected="d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";
    if (!std::ranges::equal(first->view(),expected)) return 2;
    auto second=trojan::PasswordKey::from_password(std::array<std::uint8_t,1>{'x'});
    if (!second) return 3;
    std::vector<trojan::PasswordKey> keys;
    keys.push_back(std::move(*second)); keys.push_back(std::move(*first));
    auto key0=keys[0].view(), key1=keys[1].view();
    std::array<std::string, 2> values{"x", "password"};
    auto table=trojan::UserTable::create(values);
    if (!table || table->authenticate(key1)!=1 || table->authenticate(key0)!=0) return 4;
    trojan::Key wrong{}; std::ranges::fill(wrong,'0');
    if (table->authenticate(wrong) || trojan::PasswordKey::from_password({}) ||
        trojan::PasswordKey::from_password(std::vector<std::uint8_t>(4097,'a'))) return 5;
    std::array<std::string, 2> repeated{"password", "password"};
    auto duplicate = trojan::UserTable::create(repeated);
    if (duplicate || duplicate.error() != NX_DUPLICATE_KEY) return 6;
    auto single = trojan::UserTable::create(std::span(values).subspan(1));
    if (!single || single->authenticate(key1) != 0 || single->authenticate(key0)) return 7;
    if (!trojan::PasswordKey::from_password(std::vector<std::uint8_t>(4096, 'x'))) return 8;
    std::println("Trojan SHA-224 password vector, moved credentials, multiuser lookup and limits passed");
}
