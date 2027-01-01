module plugin.wireguard.endpoint;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.admission;
import plugin.wireguard.crypto;
import plugin.wireguard.session;

namespace wireguard {
    using namespace std::chrono_literals;

    auto Endpoint::after(Clock::time_point now, Clock::duration delay) noexcept -> Clock::time_point {
        return now >= Clock::time_point::max() - delay ? Clock::time_point::max() : now + delay;
    }

    auto Endpoint::due(Clock::time_point deadline, Clock::time_point now) noexcept -> bool {
        return deadline != Clock::time_point{} && now >= deadline;
    }

    auto Endpoint::rekey_due(Clock::time_point now) const noexcept -> bool {
        return current_ && now >= current_->born &&
            (current_->session.next_counter() >= (std::uint64_t{1} << 60) ||
             (current_->initiator && now - current_->born >= 120s));
    }

    auto Endpoint::activity(Activity event, Clock::time_point now, bool current) noexcept -> void {
        auto& t = timers_;
        switch (event) {
        case Activity::begin: break;
        case Activity::queue:
            if (t.window == Clock::time_point{}) t.window = after(now, 90s);
            return;
        case Activity::manual:
            t.manual = true;
            t.window = after(now, 90s);
            return;
        case Activity::path:
            t.window = t.send_at = {};
            return;
        case Activity::key_dropped:
            t.confirmation = t.rekey = false;
            return;
        case Activity::key_installed:
        case Activity::key_confirmed:
            t.confirmation = event == Activity::key_installed;
            t.manual = t.rekey = false;
            t.window = {};
            return;
        case Activity::handshake_rx:
            // Receiving a simultaneous initiation leaves our own retry window active.
            t.manual = false;
            t.receipt = {};
            break;
        case Activity::keepalive_rx:
        case Activity::data_rx:
            if (event == Activity::data_rx && t.keepalive == Clock::time_point{}) t.keepalive = after(now, 10s);
            if (current && current_ && current_->initiator && now >= current_->born && now - current_->born >= 105s)
                t.rekey = true;
            t.receipt = {};
            break;
        case Activity::data_tx:
        case Activity::keepalive_tx:
        case Activity::handshake_tx:
            t.send_at = t.keepalive = {};
            if (event == Activity::data_tx && t.receipt == Clock::time_point{}) t.receipt = after(now, 15s);
            if (current && event != Activity::handshake_tx) {
                t.confirmation = false;
                t.rekey |= rekey_due(now);
            }
            break;
        case Activity::cookie_tx:
            t.send_at = {};
            return;
        case Activity::send_failed:
            t.send_at = after(now, 1s);
            return;
        }
        if (config_.persistent_keepalive.count()) t.persistent = after(now, config_.persistent_keepalive);
    }

    auto Endpoint::next_poll(Clock::time_point now) const noexcept -> Clock::time_point {
        if (closed_) return Clock::time_point::max();
        auto wake = Clock::time_point::max();
        // Due operations are already waiting on a send, rate limit or another request.
        auto schedule = [&](Clock::time_point at) {
            if (at > now && at < wake) wake = at;
        };
        for (auto const* key : {&current_, &previous_, &pending_})
            if (*key) schedule(after((*key)->born, reject_after_time));
        if (pending_) schedule(after(pending_->born, 15s));
        if (response_) schedule(response_->request.expires);
        else if (attempt_) {
            schedule(attempt_->phase == AttemptPhase::initiation_sent ? attempt_->retry : attempt_->request.expires);
        } else {
            if (timers_.manual && !sending_ && now >= timers_.allowed) return now;
            schedule(timers_.allowed);
        }
        schedule(timers_.window);
        schedule(timers_.receipt);
        schedule(timers_.keepalive);
        schedule(timers_.persistent);
        schedule(timers_.send_at);
        return wake;
    }

    auto Endpoint::poll(Clock::time_point now) -> std::expected<EndpointPoll, EndpointFailure> {
        auto checked = observe(now);
        if (!checked) return std::unexpected(checked.error());
        prune(now);
        EndpointPoll result;
        auto cookie = admission_.poll(now);
        if (!cookie) return std::unexpected(admission_failure(cookie.error()));
        if (response_ && now >= response_->request.expires) response_.reset();

        auto& t = timers_;
        if (due(t.window, now)) {
            clear_attempt();
            response_.reset();
            sending_.reset();
            queue_.clear();
            queued_bytes_ = 0;
            result.gave_up = true;
            t.window = t.receipt = {};
            t.manual = t.rekey = false;
            activity(Activity::begin, now);
        }
        if (*cookie && !sending_) {
            result.cookie = *cookie;
            return result;
        }
        if (response_) {
            if (!sending_) result.handshake = response_->request;
            return result;
        }

        std::optional<HandshakeReason> reason;
        if (attempt_) {
            bool sent = attempt_->phase == AttemptPhase::initiation_sent;
            if (now >= (sent ? attempt_->retry : attempt_->request.expires)) {
                if (sent || (t.window != Clock::time_point{} && now >= t.allowed))
                    reason = HandshakeReason::retry;
                else clear_attempt();
            } else if (!sent) {
                if (!sending_) result.handshake = attempt_->request;
                return result;
            }
        }
        if (sending_ && !reason) return result;
        bool path = config_.relay_only || config_.peer.has_value();
        bool persistent = due(t.persistent, now);
        if (!attempt_ && now >= t.allowed) {
            if (t.manual) reason = HandshakeReason::manual;
            else if (!pending_ || (now >= pending_->born && now - pending_->born >= 15s)) {
                if (t.rekey || due(t.receipt, now) || (!queue_.empty() && rekey_due(now)))
                    reason = HandshakeReason::rekey;
                else if (!current_ && !queue_.empty()) reason = HandshakeReason::data;
                else if (!current_ && persistent && path) reason = HandshakeReason::persistent_keepalive;
            }
        }
        if (reason) {
            if (!path) return failure(EndpointError::source);
            activity(Activity::queue, now);
            auto request = issue(*reason, AttemptPhase::initiation_requested, now);
            if (!request) return std::unexpected(request.error());
            if (!sending_) result.handshake = *request;
            return result;
        }
        if (!current_ || !path || now < t.send_at) return result;
        if (queue_.empty()) {
            if (t.confirmation || due(t.keepalive, now) || persistent) {
                std::vector<std::uint8_t> keepalive(transport_overhead);
                auto datagram = emit_transport(keepalive, OutboundKind::keepalive, now);
                if (!datagram) return std::unexpected(datagram.error());
                result.datagram = std::move(*datagram);
            }
            return result;
        }
        auto datagram = emit_transport(queue_.front().bytes, OutboundKind::data, now);
        if (!datagram) {
            if (datagram.error().protocol == Error::counter_exhausted || datagram.error().protocol == Error::expired) {
                t.manual = true;
                activity(Activity::queue, now);
                return result;
            }
            return std::unexpected(datagram.error());
        }
        queued_bytes_ -= queue_.front().length;
        queue_.pop_front();
        result.datagram = std::move(*datagram);
        return result;
    }
}
