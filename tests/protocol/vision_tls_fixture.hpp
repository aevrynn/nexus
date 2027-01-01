#pragma once
#include "vless_stream_fixture.hpp"

namespace vision_tls {
    using namespace nexus::vless;
    using Socket = corosio::local_stream_socket;
    using Data = std::vector<std::uint8_t>;
    using Stream = relay::plugin::Stream;
    using namespace std::chrono_literals;

    inline auto secret(int n) -> tls::Secret { return tls::Secret(Data(32,static_cast<Byte>(n))); }
    inline auto layer(tls::RecordDirection direction, int n) -> tls::RecordLayer {
        auto s = secret(n);
        auto key = tls::expand_label(crypto::Hash::sha256,s.view(),"key",{},16);
        auto iv = tls::expand_label(crypto::Hash::sha256,s.view(),"iv",{},12);
        if (!key || !iv) std::abort();
        auto result = tls::RecordLayer::create(direction,crypto::Aead::aes_128_gcm,key->view(),iv->view());
        if (!result) std::abort();
        return std::move(*result);
    }
    inline auto records(bool peer, bool server) -> tls::ApplicationRecords {
        auto send = peer ? 2 : 1, recv = peer ? 1 : 2;
        return {layer(tls::RecordDirection::send,send),layer(tls::RecordDirection::receive,recv),16385,16385,
                crypto::Hash::sha256,crypto::Aead::aes_128_gcm,16,secret(send),secret(recv),
                server ? tls::ApplicationRole::server : tls::ApplicationRole::client};
    }
    inline auto request(Command command, bool vision) -> Data {
        static constexpr std::array<Byte,4> host{127,0,0,1};
        return vless_fixture::encode({vless_fixture::user,command,vision,
            {Family::ipv4,static_cast<std::uint16_t>(command == Command::datagram ? 53 : 443),host}});
    }
    inline auto framed(Bytes data, vision::Action action = vision::Action::plain) -> Data {
        auto const& user = vless_fixture::user;
        Data result(user.begin(), user.end());
        result.insert(result.end(), {std::to_underlying(action),0,static_cast<Byte>(data.size()),0,0});
        result.append_range(data);
        return result;
    }
    inline auto send(Socket& peer, bool server, Bytes data, bool close = true, Bytes raw = {}) -> bool {
        tls::ApplicationIo tls(records(true, server));
        if (!tls.send(data)) return false;
        Data wire(tls.pending_output().begin(),tls.pending_output().end());
        if (close) {
            if (!tls.written(tls.pending_output().size()) || !tls.close_notify()) return false;
            wire.append_range(tls.pending_output());
        }
        wire.append_range(raw);
        return ::send(peer.native_handle(),wire.data(),wire.size(),MSG_NOSIGNAL)==static_cast<ssize_t>(wire.size());
    }

    inline auto read(Socket& peer) -> Data {
        Data wire;
        std::array<Byte,4096> input{};
        for (;;) {
            auto n = ::recv(peer.native_handle(),input.data(),input.size(),MSG_DONTWAIT);
            if (n > 0) { wire.insert(wire.end(),input.begin(),input.begin()+n); continue; }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return {};
            return wire;
        }
    }

    inline auto matches(Bytes input, Bytes header, Bytes data, bool framed,
                        bool close, Bytes suffix = {}) -> bool {
        auto cipher = layer(tls::RecordDirection::receive,1);
        for (int index = 0; index < (close ? 3 : 2); ++index) {
            if (input.size() < 5) return false;
            auto size = 5u + word(input.subspan(3));
            if (size > input.size()) return false;
            auto record = cipher.open(input.first(size));
            if (!record) return false;
            input = input.subspan(size);
            if (index == 2) {
                if (record->type != tls::ContentType::alert) return false;
            } else if (record->type != tls::ContentType::application_data) return false;
            else if (!index || !framed) {
                if (!std::ranges::equal(record->content, index ? data : header)) return false;
            } else {
                vision::Filter filter;
                Data plain(data.size());
                auto decoded = filter.reader.receive(filter.observation, vless_fixture::user, record->content, plain, false);
                if (!decoded || decoded->produced != data.size() || decoded->consumed != record->content.size() ||
                    !std::ranges::equal(plain, data) || (!suffix.empty() && decoded->action != vision::Action::direct))
                    return false;
            }
        }
        return std::ranges::equal(input, suffix);
    }
    inline auto receive(Stream& stream, Bytes data, bool expect_eof = true) -> capy::task<bool> {
        std::array<Byte,2> buffer;
        for (;;) {
            auto n = co_await stream.read(buffer);
            if (!n || *n > data.size() || *n > buffer.size()) co_return false;
            if (!*n) co_return data.empty();
            if (!std::ranges::equal(std::span(buffer).first(*n), data.first(*n))) co_return false;
            data = data.subspan(*n);
            if (!expect_eof && data.empty()) co_return true;
        }
    }
    inline auto connect(Stream& stream, bool mux) -> capy::task<bool> {
        return stream.connect({corosio::ipv4_address::loopback(),443}, {}, mux,
                              std::chrono::steady_clock::now()+2s, {});
    }
}
