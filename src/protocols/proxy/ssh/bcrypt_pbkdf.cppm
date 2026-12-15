export module ssh.bcrypt_pbkdf;
import std;

export namespace ssh {
    // OpenBSD bcrypt_pbkdf (used by OpenSSH encrypted private keys).
    [[nodiscard]] auto bcrypt_pbkdf(std::span<std::uint8_t const> password,
                                    std::span<std::uint8_t const> salt,
                                    std::uint32_t rounds,
                                    std::span<std::uint8_t> out) -> bool;
}
