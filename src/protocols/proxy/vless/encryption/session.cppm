export module vless.encryption_session;
import std;
import capy;
import containers.flat_hash_map;
import containers.flat_hash_set;
import corosio;
import crypto;
import crypto.mlkem;
import tls.application_io;
import tls.corosio_application;
import tls.byte_stream;
export import vless.encryption_common;

export namespace vless::encryption {
    // Shared immutable + 0-RTT ticket-caching client context for one VLESS outbound.
    class ClientContext {
        using Clock = std::chrono::steady_clock;

        struct RelayKey {
            bool is_mlkem = false;
            std::vector<std::uint8_t> pub_bytes;
            std::array<std::uint8_t, 32> hash32{};
        };

        std::vector<RelayKey> relays_;
        std::size_t relays_wire_len_ = 0;
        XorMode xor_mode_ = XorMode::native;
        bool zero_rtt_ = false;
        PaddingPolicy padding_;

        mutable std::mutex mutex_;
        Clock::time_point expire_{};
        std::array<std::uint8_t, 64> pfs_key_{};
        std::array<std::uint8_t, 16> ticket_{};
        bool has_ticket_ = false;

    public:
        ~ClientContext() {
            crypto::cleanse(pfs_key_);
            crypto::cleanse(ticket_);
        }
        ClientContext(ClientContext const&) = delete;
        auto operator=(ClientContext const&) -> ClientContext& = delete;

        [[nodiscard]] static auto create(ClientConfig const& cfg) -> std::expected<std::shared_ptr<ClientContext>, std::string> {
            if (cfg.nfs_public_keys.empty()) return std::unexpected("empty VLESS encryption public keys");
            auto ctx = std::shared_ptr<ClientContext>(new ClientContext());
            ctx->xor_mode_ = cfg.xor_mode;
            ctx->zero_rtt_ = cfg.zero_rtt;
            ctx->padding_ = cfg.padding;
            for (auto const& k : cfg.nfs_public_keys) {
                if (k.size() != 32 && k.size() != 1184)
                    return std::unexpected("invalid VLESS encryption relay key size");
                RelayKey rk;
                rk.is_mlkem = (k.size() == 1184);
                rk.pub_bytes = k;
                rk.hash32 = blake3_sum256(k);
                ctx->relays_wire_len_ += (rk.is_mlkem ? 1088u : 32u) + 32u;
                ctx->relays_.push_back(std::move(rk));
            }
            ctx->relays_wire_len_ -= 32u;
            return ctx;
        }

        [[nodiscard]] auto relays() const noexcept -> std::span<RelayKey const> { return relays_; }
        [[nodiscard]] auto relays_wire_len() const noexcept -> std::size_t { return relays_wire_len_; }
        [[nodiscard]] auto xor_mode() const noexcept -> XorMode { return xor_mode_; }
        [[nodiscard]] auto zero_rtt() const noexcept -> bool { return zero_rtt_; }
        [[nodiscard]] auto padding() const noexcept -> PaddingPolicy const& { return padding_; }
        struct CachedTicket {
            std::array<std::uint8_t, 64> pfs_key{};
            std::array<std::uint8_t, 16> ticket{};
            ~CachedTicket() { crypto::cleanse(pfs_key); crypto::cleanse(ticket); }
        };

        [[nodiscard]] auto acquire_ticket() const -> std::optional<CachedTicket> {
            if (!zero_rtt_) return std::nullopt;
            std::lock_guard lock(mutex_);
            if (!has_ticket_ || Clock::now() >= expire_) return std::nullopt;
            CachedTicket out;
            out.pfs_key = pfs_key_;
            out.ticket = ticket_;
            return out;
        }

        auto store_ticket(std::span<std::uint8_t const, 64> pfs_key, std::span<std::uint8_t const, 16> ticket,
            std::uint16_t seconds) -> void {
            if (!zero_rtt_ || seconds == 0) return;
            std::lock_guard lock(mutex_);
            std::ranges::copy(pfs_key, pfs_key_.begin());
            std::ranges::copy(ticket, ticket_.begin());
            expire_ = Clock::now() + std::chrono::seconds(seconds);
            has_ticket_ = true;
        }

        auto invalidate_ticket(std::span<std::uint8_t const> united_key) -> void {
            std::lock_guard lock(mutex_);
            if (has_ticket_ && united_key.size() >= 64 &&
                crypto::constant_time_equal(united_key.first(64), pfs_key_)) {
                expire_ = Clock::now();
                has_ticket_ = false;
            }
        }

    private:
        ClientContext() = default;
    };

    // Shared server decryption context with bounded 0-RTT ticket table & replay protection.
    class ServerContext {
        using Clock = std::chrono::steady_clock;

        struct RelaySecret {
            bool is_mlkem = false;
            std::optional<crypto::X25519Private> x25519;
            std::optional<crypto::Mlkem768Private> mlkem;
            std::vector<std::uint8_t> pub_bytes;
            std::array<std::uint8_t, 32> hash32{};
        };

        struct TicketHash { auto operator()(std::array<std::uint8_t, 16> const& k) const noexcept -> std::size_t { std::size_t h = 0; std::memcpy(&h, k.data(), sizeof(h)); return h; } };
        struct Key32Hash { auto operator()(std::array<std::uint8_t, 32> const& k) const noexcept -> std::size_t { std::size_t h = 0; std::memcpy(&h, k.data(), sizeof(h)); return h; } };

        struct SessionEntry {
            std::array<std::uint8_t, 64> pfs_key{};
            Clock::time_point expires_at{};
            containers::FlatHashSet<std::array<std::uint8_t, 32>, Key32Hash> seen_nfs;
            ~SessionEntry() { crypto::cleanse(pfs_key); }
        };

        std::vector<RelaySecret> relays_; std::size_t relays_wire_len_ = 0; XorMode xor_mode_ = XorMode::native;
        std::int64_t seconds_from_ = 0, seconds_to_ = 0; PaddingPolicy padding_;
        mutable std::mutex mutex_;
        containers::FlatHashMap<std::array<std::uint8_t, 16>, std::unique_ptr<SessionEntry>, TicketHash> sessions_;
        std::deque<std::array<std::uint8_t, 16>> ticket_fifo_;
        static constexpr std::size_t kMaxSessions = 4096;
        auto prune_locked(Clock::time_point now) -> void {
            while (!ticket_fifo_.empty()) {
                auto it = sessions_.find(ticket_fifo_.front());
                if (it == sessions_.end()) { ticket_fifo_.pop_front(); continue; }
                if (now < it->second->expires_at) break;
                sessions_.erase(it); ticket_fifo_.pop_front();
            }
        }

        ServerContext() = default;

    public:
        ServerContext(ServerContext const&) = delete;
        auto operator=(ServerContext const&) -> ServerContext& = delete;

        [[nodiscard]] static auto create(ServerConfig const& cfg) -> std::expected<std::shared_ptr<ServerContext>, std::string> {
            if (cfg.nfs_private_keys.empty()) return std::unexpected("empty VLESS decryption private keys");
            auto ctx = std::shared_ptr<ServerContext>(new ServerContext());
            ctx->xor_mode_ = cfg.xor_mode;
            ctx->seconds_from_ = cfg.seconds_from;
            ctx->seconds_to_ = cfg.seconds_to;
            ctx->padding_ = cfg.padding;
            for (auto const& k : cfg.nfs_private_keys) {
                RelaySecret rs;
                if (k.size() == 32) {
                    auto priv = crypto::X25519Private::from_bytes(k);
                    if (!priv) return std::unexpected("invalid VLESS decryption X25519 key");
                    auto pub = priv->public_key();
                    if (!pub) return std::unexpected("invalid VLESS decryption X25519 public key");
                    rs.pub_bytes.assign(pub->begin(), pub->end());
                    rs.x25519.emplace(std::move(*priv));
                    ctx->relays_wire_len_ += 32u + 32u;
                } else if (k.size() == 64) {
                    auto priv = crypto::Mlkem768Private::from_seed(k);
                    if (!priv) return std::unexpected("invalid VLESS decryption ML-KEM-768 seed");
                    auto pub = priv->public_key();
                    if (!pub) return std::unexpected("invalid VLESS decryption ML-KEM-768 public key");
                    rs.is_mlkem = true;
                    rs.pub_bytes.assign(pub->begin(), pub->end());
                    rs.mlkem.emplace(std::move(*priv));
                    ctx->relays_wire_len_ += 1088u + 32u;
                } else {
                    return std::unexpected("invalid VLESS decryption relay key size");
                }
                rs.hash32 = blake3_sum256(rs.pub_bytes);
                ctx->relays_.push_back(std::move(rs));
            }
            ctx->relays_wire_len_ -= 32u;
            return ctx;
        }

        [[nodiscard]] auto relays() const noexcept -> std::span<RelaySecret const> { return relays_; }
        [[nodiscard]] auto relays_wire_len() const noexcept -> std::size_t { return relays_wire_len_; }
        [[nodiscard]] auto xor_mode() const noexcept -> XorMode { return xor_mode_; }
        [[nodiscard]] auto zero_rtt_allowed() const noexcept -> bool { return seconds_from_ > 0 || seconds_to_ > 0; }
        [[nodiscard]] auto padding() const noexcept -> PaddingPolicy const& { return padding_; }

        [[nodiscard]] auto issue_ticket(std::span<std::uint8_t const, 64> pfs_key) -> std::array<std::uint8_t, 16> {
            std::array<std::uint8_t, 16> ticket{};
            if (!crypto::random_bytes(ticket)) return ticket;
            std::int64_t seconds = 0;
            if (seconds_to_ == 0) {
                seconds = (seconds_from_ * rand_between(50, 100)) / 100;
            } else {
                seconds = rand_between(seconds_from_, seconds_to_);
            }
            seconds = std::clamp<std::int64_t>(seconds, 0, 65535);
            auto enc = encode_length(static_cast<std::size_t>(seconds));
            ticket[0] = enc[0];
            ticket[1] = enc[1];
            if (seconds > 0) {
                auto now = Clock::now();
                auto ttl = std::chrono::seconds(std::max(seconds_from_, seconds_to_) + 120);
                std::lock_guard lock(mutex_);
                prune_locked(now);
                while (sessions_.size() >= kMaxSessions && !ticket_fifo_.empty()) {
                    sessions_.erase(ticket_fifo_.front()); ticket_fifo_.pop_front();
                }
                if (sessions_.size() >= kMaxSessions) sessions_.erase(sessions_.begin());
                auto entry = std::make_unique<SessionEntry>();
                std::ranges::copy(pfs_key, entry->pfs_key.begin()); entry->expires_at = now + ttl;
                sessions_.insert_or_assign(ticket, std::move(entry)); ticket_fifo_.push_back(ticket);
            }
            return ticket;
        }

        enum class TicketStatus : std::uint8_t { ok, expired, replay };

        [[nodiscard]] auto consume_ticket(std::array<std::uint8_t, 16> const& ticket,
            std::array<std::uint8_t, 32> const& nfs_key, std::array<std::uint8_t, 64>& out_pfs_key) -> TicketStatus {
            auto now = Clock::now();
            std::lock_guard lock(mutex_);
            prune_locked(now);
            auto it = sessions_.find(ticket);
            if (it == sessions_.end() || now >= it->second->expires_at) return TicketStatus::expired;
            if (it->second->seen_nfs.contains(nfs_key)) return TicketStatus::replay;
            it->second->seen_nfs.insert(nfs_key);
            out_pfs_key = it->second->pfs_key;
            return TicketStatus::ok;
        }
    };

    namespace detail {
        template<class Lower>
        auto read_exact_raw(Lower& lower, std::span<std::uint8_t> dst,
            tls::detail::ApplicationDeadline deadline) -> capy::task<bool> {
            std::size_t off = 0;
            while (off < dst.size()) {
                auto res = co_await lower.read(dst.subspan(off), deadline);
                if (!res || *res == 0) co_return false;
                off += *res;
            }
            co_return true;
        }
    }

    // Encrypted VLESS byte stream matching Xray-core's CommonConn + XorConn.
    // Satisfies the PlainStream contract for vless::detail::TcpClient and TlsInbound.
    template<class Lower>
    class EncryptedStream {
        Lower* lower_ = nullptr;
        std::shared_ptr<ClientContext> client_ctx_;
        std::array<std::uint8_t, 96> united_key_{};
        bool use_aes_ = true;
        std::vector<std::uint8_t> pre_write_;
        std::unique_ptr<VlessAead> write_aead_;
        std::unique_ptr<VlessAead> read_aead_;
        std::size_t pending_peer_padding_ = 0;
        std::optional<XorWireState> xor_wire_;
        std::vector<std::uint8_t> raw_in_, plain_buf_, tx_frame_;
        std::size_t plain_off_ = 0;
        bool failed_ = false;

        auto read_wire_exact(std::span<std::uint8_t> dst, tls::detail::ApplicationDeadline deadline) -> capy::task<bool> {
            if (!co_await detail::read_exact_raw(*lower_, dst, deadline)) co_return false;
            if (xor_wire_) xor_wire_->unmask_inbound(dst);
            co_return true;
        }

    public:
        EncryptedStream() = default;
        ~EncryptedStream() { crypto::cleanse(united_key_); }
        EncryptedStream(EncryptedStream const&) = delete;
        auto operator=(EncryptedStream const&) -> EncryptedStream& = delete;
        EncryptedStream(EncryptedStream&& other) noexcept
            : lower_(std::exchange(other.lower_, nullptr)),
              client_ctx_(std::move(other.client_ctx_)),
              united_key_(other.united_key_),
              use_aes_(other.use_aes_),
              pre_write_(std::move(other.pre_write_)),
              write_aead_(std::move(other.write_aead_)),
              read_aead_(std::move(other.read_aead_)),
              pending_peer_padding_(std::exchange(other.pending_peer_padding_, 0)),
              xor_wire_(std::move(other.xor_wire_)),
              raw_in_(std::move(other.raw_in_)), plain_buf_(std::move(other.plain_buf_)), tx_frame_(std::move(other.tx_frame_)),
              plain_off_(std::exchange(other.plain_off_, 0)),
              failed_(std::exchange(other.failed_, true)) {
            crypto::cleanse(other.united_key_);
        }
        auto operator=(EncryptedStream&& other) noexcept -> EncryptedStream& {
            if (this != &other) {
                crypto::cleanse(united_key_);
                lower_ = std::exchange(other.lower_, nullptr);
                client_ctx_ = std::move(other.client_ctx_);
                united_key_ = other.united_key_;
                use_aes_ = other.use_aes_;
                pre_write_ = std::move(other.pre_write_);
                write_aead_ = std::move(other.write_aead_);
                read_aead_ = std::move(other.read_aead_);
                pending_peer_padding_ = std::exchange(other.pending_peer_padding_, 0);
                xor_wire_ = std::move(other.xor_wire_);
                raw_in_ = std::move(other.raw_in_); plain_buf_ = std::move(other.plain_buf_); tx_frame_ = std::move(other.tx_frame_);
                plain_off_ = std::exchange(other.plain_off_, 0);
                failed_ = std::exchange(other.failed_, true);
                crypto::cleanse(other.united_key_);
            }
            return *this;
        }

        EncryptedStream(Lower& lower, std::span<std::uint8_t const, 96> united_key, bool use_aes,
            std::unique_ptr<VlessAead> write_aead, std::unique_ptr<VlessAead> read_aead,
            std::vector<std::uint8_t> pre_write = {}, std::size_t peer_padding = 0,
            std::optional<XorWireState> xor_wire = {}, std::shared_ptr<ClientContext> client_ctx = {}) noexcept
            : lower_(&lower), client_ctx_(std::move(client_ctx)), use_aes_(use_aes),
              pre_write_(std::move(pre_write)), write_aead_(std::move(write_aead)),
              read_aead_(std::move(read_aead)), pending_peer_padding_(peer_padding),
              xor_wire_(std::move(xor_wire)) {
            std::ranges::copy(united_key, united_key_.begin());
        }

        auto cancel() noexcept -> void { failed_ = true; if (lower_) lower_->cancel(); }

        auto send(std::span<std::uint8_t const> input, tls::detail::ApplicationDeadline deadline = {})
            -> capy::task<bool> {
            if (failed_ || !lower_ || !write_aead_) co_return false;
            if (input.empty()) co_return true;
            auto& frame = tx_frame_;
            while (!input.empty()) {
                auto chunk = input.first(std::min(input.size(), kMaxChunkPlaintext));
                input = input.subspan(chunk.size());
                auto const record_size = kHeaderBytes + chunk.size() + kTagBytes;
                auto const prefix = pre_write_.size();
                frame.resize(prefix + record_size);
                if (prefix) {
                    std::ranges::copy(pre_write_, frame.begin());
                    pre_write_.clear();
                }
                auto record = std::span(frame).subspan(prefix, record_size);
                encode_header(record, chunk.size() + kTagBytes);
                bool const rekey = write_aead_->at_max_nonce();
                auto sealed = write_aead_->seal_to(record.subspan(kHeaderBytes), chunk, record.first(kHeaderBytes));
                if (!sealed || *sealed != chunk.size() + kTagBytes) {
                    failed_ = true;
                    co_return false;
                }
                if (rekey && !write_aead_->reset(record, united_key_, use_aes_)) {
                    failed_ = true;
                    co_return false;
                }
                if (xor_wire_) xor_wire_->mask_outbound(frame);
                if (!co_await lower_->send(frame, deadline)) {
                    failed_ = true;
                    co_return false;
                }
            }
            co_return true;
        }

        auto read(std::span<std::uint8_t> output, tls::detail::ApplicationDeadline deadline = {},
            tls::detail::ReadTimeoutPolicy policy = tls::detail::ReadTimeoutPolicy::cancel_connection)
            -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
            using Err = tls::detail::ByteStreamError;
            if (failed_ || !lower_) co_return std::unexpected(Err::state);
            if (output.empty()) co_return std::size_t{0};

            // Client 0-RTT: first 16 bytes from server are serverRandom.
            if (!read_aead_) {
                std::array<std::uint8_t, 16> server_random{};
                if (!co_await read_wire_exact(server_random, deadline)) {
                    if (client_ctx_) client_ctx_->invalidate_ticket(united_key_);
                    failed_ = true;
                    co_return std::unexpected(Err::io);
                }
                auto aead = std::make_unique<VlessAead>();
                if (!aead->reset(server_random, united_key_, use_aes_)) {
                    failed_ = true;
                    co_return std::unexpected(Err::protocol);
                }
                read_aead_ = std::move(aead);
                if (xor_wire_) {
                    auto peer_ctr = Aes256Ctr::create(united_key_, server_random);
                    if (!peer_ctr) { failed_ = true; co_return std::unexpected(Err::protocol); }
                    xor_wire_->in_ctr.emplace(std::move(*peer_ctr));
                }
            }

            // Client 1-RTT: lazily consume server's encrypted padding.
            if (pending_peer_padding_ > 0) {
                raw_in_.resize(pending_peer_padding_);
                if (!co_await read_wire_exact(raw_in_, deadline)) {
                    failed_ = true;
                    co_return std::unexpected(Err::io);
                }
                if (raw_in_.size() < kTagBytes ||
                    !read_aead_->open_to(std::span(raw_in_).first(raw_in_.size() - kTagBytes), raw_in_)) {
                    failed_ = true;
                    co_return std::unexpected(Err::protocol);
                }
                pending_peer_padding_ = 0;
            }

            if (plain_off_ < plain_buf_.size()) {
                auto avail = plain_buf_.size() - plain_off_;
                auto take = std::min(avail, output.size());
                std::copy_n(plain_buf_.begin() + static_cast<std::ptrdiff_t>(plain_off_), take, output.begin());
                plain_off_ += take;
                if (plain_off_ == plain_buf_.size()) { plain_buf_.clear(); plain_off_ = 0; }
                co_return take;
            }

            std::array<std::uint8_t, kHeaderBytes> hdr{};
            {
                constexpr bool has_policy = requires { lower_->read(std::span<std::uint8_t>(hdr), deadline, policy); };
                auto first = [&]() {
                    if constexpr (has_policy) return lower_->read(hdr, deadline, policy);
                    else return lower_->read(hdr, deadline);
                }();
                auto r = co_await std::move(first);
                if (!r) {
                    auto is_to = [&]() noexcept {
                        if constexpr (std::same_as<std::remove_cvref_t<decltype(r.error())>, Err>) return r.error() == Err::timeout;
                        else if constexpr (std::same_as<std::remove_cvref_t<decltype(r.error())>, std::error_code>) return r.error() == std::errc::timed_out;
                        else return false;
                    }();
                    if (has_policy && policy == tls::detail::ReadTimeoutPolicy::preserve_connection && is_to && !failed_)
                        co_return std::unexpected(Err::timeout);
                    failed_ = true; co_return std::unexpected(Err::io);
                }
                if (*r == 0) co_return std::size_t{0};
                if (xor_wire_) xor_wire_->unmask_inbound(std::span(hdr).first(*r));
                if (*r < hdr.size() && !co_await read_wire_exact(std::span(hdr).subspan(*r), deadline)) {
                    failed_ = true; co_return std::unexpected(Err::io);
                }
            }

            auto payload_len = decode_header(hdr);
            if (!payload_len) {
                if (client_ctx_) client_ctx_->invalidate_ticket(united_key_);
                failed_ = true;
                co_return std::unexpected(Err::protocol);
            }

            raw_in_.resize(*payload_len);
            if (!co_await read_wire_exact(raw_in_, deadline)) {
                failed_ = true;
                co_return std::unexpected(Err::io);
            }

            auto const plain_len = *payload_len - kTagBytes;
            std::unique_ptr<VlessAead> next_aead;
            if (read_aead_->at_max_nonce()) {
                std::vector<std::uint8_t> rekey_ctx;
                rekey_ctx.reserve(kHeaderBytes + *payload_len);
                rekey_ctx.insert(rekey_ctx.end(), hdr.begin(), hdr.end());
                rekey_ctx.insert(rekey_ctx.end(), raw_in_.begin(), raw_in_.end());
                next_aead = std::make_unique<VlessAead>();
                if (!next_aead->reset(rekey_ctx, united_key_, use_aes_)) {
                    failed_ = true;
                    co_return std::unexpected(Err::protocol);
                }
            }

            if (plain_len <= output.size()) {
                auto opened = read_aead_->open_to(output.first(plain_len), raw_in_, hdr);
                if (next_aead) read_aead_ = std::move(next_aead);
                if (!opened || *opened != plain_len) {
                    if (client_ctx_) client_ctx_->invalidate_ticket(united_key_);
                    failed_ = true; co_return std::unexpected(Err::protocol);
                }
                client_ctx_.reset();
                co_return plain_len;
            }
            plain_buf_.resize(plain_len);
            auto opened = read_aead_->open_to(plain_buf_, raw_in_, hdr);
            if (next_aead) read_aead_ = std::move(next_aead);
            if (!opened || *opened != plain_len) {
                if (client_ctx_) client_ctx_->invalidate_ticket(united_key_);
                failed_ = true; co_return std::unexpected(Err::protocol);
            }
            client_ctx_.reset();
            std::copy_n(plain_buf_.begin(), output.size(), output.begin());
            plain_off_ = output.size();
            co_return output.size();
        }
        auto close_output(tls::detail::ApplicationDeadline deadline = {}) -> capy::task<bool> {
            if (!lower_) co_return false;
            if constexpr (requires { lower_->close_output(deadline); }) co_return co_await lower_->close_output(deadline);
            else co_return true;
        }
    };
}
