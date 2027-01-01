module;
#include <nexus/protocol_tls_memory.h>
module plugin.openvpn.tunnel;
import std;
import plugin.openvpn.profile;

namespace ovpn {
    auto Tunnel::client_hello() -> bool {
        auto& key = exchange_->client_key.emplace();
        auto const& client = *cfg_.client;
        auto const& offered = cfg_.handshake.data_ciphers;
        auto cipher = active_ ? data_.active_cipher() : offered.front();
        if (!random(cfg_.api, key.pre_master) || !random(cfg_.api, key.random1) || !random(cfg_.api, key.random2))
            return false;
        key.options = build_options_string(transport_, cipher, mtu_, false, cfg_.handshake.tls_auth_enabled);
        key.peer_info = build_client_peer_info(active_ ? std::span<Cipher const>(&cipher, 1) : std::span<Cipher const>(offered),
                                              mtu_, true);
        if (active_ && !token_.empty()) {
            key.username = token_user_;
            key.password = token_;
        } else if (!active_ || !nocache_) {
            key.username = client.username;
            key.password = client.password;
        }
        auto wire = encode_key_method2_client(key);
        if (!wire) return false;
        Wipe wipe{*wire};
        return send(*wire);
    }

    auto Tunnel::client_step(std::uint64_t now, Outcome& out) -> bool {
        auto& ex = *exchange_;
        if (phase_ == Phase::keys && !ex.plain.front()) {
            if (ex.plain.size() < 69) return true;
            std::size_t consumed{};
            auto server = decode_key_method2_server(ex.plain, &consumed);
            if (!server) return true;
            auto& key = *ex.client_key;
            auto material = derive_key_method2_keys(cfg_.api, key.pre_master, key.random1, server->random1,
                key.random2, server->random2, control_.local_session_id(), control_.remote_session_id());
            ex.consume(consumed);
            ex.client_key.reset();
            if (!material) return false;
            if (active_) {
                if (!data_.stage_key(data_.active_cipher(), *material, control_.key_id())) return false;
                promote(now, out);
                return true;
            }
            ex.keys.emplace(std::move(*material));
            phase_ = Phase::push;
            push_ = std::make_unique<PushConfig>();
            static constexpr std::string_view request("PUSH_REQUEST\0", 13);
            return send(bytes(request));
        }

        auto input = text(ex.plain);
        auto end = input.find('\0');
        if (end == input.npos) return true;
        auto accepted = client_notice(input.substr(0, end), now, out);
        ex.consume(end + 1);
        return accepted;
    }

    auto Tunnel::client_notice(std::string_view message, std::uint64_t now, Outcome& out) -> bool {
        auto& cfg = *cfg_.client;
        switch (classify_control_message(message)) {
        case ControlMessageKind::exit_notify:
        case ControlMessageKind::halt:
            attempt_->stop = true;
            return false;
        case ControlMessageKind::restart: return false;
        case ControlMessageKind::auth_pending: {
            auto notice = parse_auth_pending(message);
            if (!notice) return false;
            if (notice->timeout_s && *notice->timeout_s)
                deadline_ = std::min(deadline_, now + std::uint64_t{*notice->timeout_s} * 1000);
            return true;
        }
        case ControlMessageKind::auth_failed: {
            auto notice = parse_auth_failed(message);
            if (!notice || !notice->temporary) attempt_->stop = true;
            else {
                attempt_->delay = std::uint64_t{notice->backoff_s} * 1000;
                attempt_->retry_here = notice->advance == "no" && !attempt_->retried;
            }
            return false;
        }
        case ControlMessageKind::push_reply: break;
        default: return true;
        }
        if (phase_ != Phase::push || !exchange_->keys) return false;
        auto& pushed = *push_;
        if (!append_push_reply(cfg_.api, pushed, message, cfg.filters)) return false;
        if (pushed.push_continuation == 2) return true;
        if (cfg.route_no_pull) {
            pushed.routes_v4.clear();
            pushed.routes_v6.clear();
            pushed.redirect_gateway = pushed.redirect_gateway_v6 = false;
        }
        auto const& allowed = cfg_.handshake.data_ciphers;
        auto cipher = pushed.cipher.value_or(allowed.front());
        if (cfg.restrict_cipher && !validate_pushed_cipher(allowed, cipher)) return false;
        if (!data_.init(cipher, *exchange_->keys, pushed.peer_id, now)) return false;
        apply_push_keepalive(ping_s_, restart_s_, pushed);
        compression_ = pushed.compression;
        if (!exit_count_ && pushed.explicit_exit_notify)
            exit_count_ = static_cast<std::uint8_t>(std::min<std::uint16_t>(*pushed.explicit_exit_notify, 5));
        nocache_ = pushed.auth_nocache;
        if (auto credentials = resolve_auth_token_credentials(pushed, cfg.username)) {
            token_user_ = std::move(credentials->first);
            token_ = std::move(credentials->second);
        }
        phase_ = Phase::up;
        active_ = out.established = true;
        activated_ = last_tx_ = last_rx_ = now;
        deadline_ = never;
        return true;
    }

    auto Tunnel::deny(std::string_view reason) -> bool {
        auto msg = encode_control_message(encode_auth_failed(reason));
        active_ = false;
        phase_ = Phase::closing;
        return send(msg);
    }

    auto Tunnel::server_step(std::uint64_t now, Outcome& out) -> bool {
        auto const& server = *cfg_.server;
        auto& ex = *exchange_;
        if (phase_ == Phase::keys) {
            if (ex.plain.size() < 125) return true;
            std::size_t consumed{};
            auto client = decode_key_method2_client(ex.plain, consumed);
            if (!client) return true;
            auto const& user = client->username;
            auto const& pass = client->password;
            bool const token = active_ && !token_.empty() && user == token_user_ &&
                equal(cfg_.api, bytes(pass), bytes(token_));
            if (!token && !server.accepts(cfg_.api, user, pass)) return deny("authentication failed");
            if (!active_) {
                username_ = user.empty() && certificate_ ? *certificate_ : user;
                if (server.issue_token && !server.users.empty()) {
                    std::array<std::uint8_t, 24> id;
                    Wipe wipe{id};
                    if (!random(cfg_.api, id)) return false;
                    token_ = hex_encode(id);
                    token_user_ = username_.empty() ? "vpn-user" : username_;
                }
            }
            auto reply = control_.server_accept_key_method2(cfg_.api, *client, cfg_.handshake, mtu_);
            if (!reply) return false;
            ex.consume(active_ ? ex.plain.size() : consumed);
            if (active_) {
                if (!data_.stage_key(reply->negotiated_cipher, reply->keys, control_.key_id())) return false;
                renewed_token_ = token;
                phase_ = Phase::staged;
            } else {
                ex.cipher = reply->negotiated_cipher;
                ex.keys.emplace(std::move(reply->keys));
                phase_ = Phase::push;
            }
            return send(reply->server_km_wire);
        }

        auto message = text(ex.plain);
        auto end = message.find('\0');
        if (end == message.npos) return true;
        auto kind = classify_control_message(message.substr(0, end));
        if (kind == ControlMessageKind::exit_notify) out.exit = true;
        if (kind != ControlMessageKind::push_request || !ex.keys) return false;
        lease_ = pool_->allocate();
        if (!lease_) return deny("address pool exhausted");

        auto push = server.push;
        push.mtu = mtu_;
        lease_->assign(push, ex.cipher);
        if (!token_.empty()) {
            push.auth_token = token_;
            push.auth_token_user = encode_base64(bytes(token_user_));
        }
        auto response = encode_push_reply(cfg_.api, push);
        response.push_back('\0');
        auto sent = send(bytes(response));
        cleanse(response);
        if (!sent || !data_.init(ex.cipher, *ex.keys, lease_->peer_id, now)) return false;
        phase_ = Phase::up;
        active_ = out.established = true;
        activated_ = last_tx_ = last_rx_ = now;
        deadline_ = never;
        return true;
    }
}
