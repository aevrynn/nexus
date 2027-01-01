export module relay.unix_readiness;

export namespace relay {
    struct ListenerReadiness {
        auto close() noexcept -> void {}
    };
}
