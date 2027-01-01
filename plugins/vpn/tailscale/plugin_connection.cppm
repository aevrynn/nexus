module;
#include <nexus/protocol_mesh.h>
export module plugin.tailscale.connection;
import std;
import plugin.tailscale.application;
import plugin.tailscale.config;
import plugin.tailscale.control;
import plugin.tailscale.control_early;
import plugin.tailscale.control_http;
import plugin.tailscale.control_key_fetch;
import plugin.tailscale.derp;
import plugin.tailscale.device;
import plugin.tailscale.http;
import plugin.tailscale.services;

export namespace tailscale {
    class ControlConnection {
        enum class Stage { key, upgrade, handshake, preface, application };
        Config& config_;
        Device& device_;
        Channel& channel_;
        ControlAuthority& authority_;
        Stage stage_;
        Reply reply_;
        bool request_sent_=false;
        std::optional<control::ClientHandshake> handshake_;
        std::array<std::uint8_t,3+control::max_public_hint> challenge_{};
        std::size_t received_{};
        control::Records records_;
        control::RecordDecoder decoder_;
        std::unique_ptr<std::uint8_t[]> storage_;
        std::optional<control_http::EarlyPrefaceDecoder> preface_;
        std::optional<Application> app_;
        std::array<std::uint8_t,control::max_record_plaintext> plain_;

        auto send_request(Event& event) -> int {
            if (request_sent_) return NX_MESH_IDLE;
            request_sent_=true;
            if (stage_==Stage::key) {
                auto request=control_key_fetch::encode_key_request(config_.url);
                if (!request) { fatal=true; return NX_MESH_CLOSE; }
                return copy_out(event,bytes(*request));
            }
            auto ephemeral=control::EphemeralPrivate::generate(config_.services.keys);
            if (!ephemeral) return NX_MESH_CLOSE;
            auto initial=handshake_->start(std::move(*ephemeral),point(event.now_ns));
            if (!initial) return NX_MESH_CLOSE;
            auto encoded=control_http::encode_upgrade_request({event.output,event.capacity},config_.url.authority,*initial,config_.url.base_path);
            if (!encoded) { fatal=true; return NX_MESH_CLOSE; }
            event.written=*encoded;
            return NX_MESH_TRANSFER;
        }
        auto finish_handshake(Bytes& input,std::uint64_t now) -> bool {
            while (!input.empty()) {
                auto target=received_<3 ? std::size_t{3} : 3u+be16(challenge_.data()+1);
                if (target>challenge_.size()) return false;
                auto amount=std::min(input.size(),target-received_);
                std::copy_n(input.begin(),amount,challenge_.begin()+received_);
                input=input.subspan(amount);
                received_+=amount;
                if (received_<3 || received_<3u+be16(challenge_.data()+1)) continue;
                if (!handshake_->finish(Bytes(challenge_).first(received_),point(now))) return false;
                auto keys=handshake_->take_transport();
                if (!keys || !records_.install(std::move(*keys))) return false;
                handshake_.reset();
                storage_=std::make_unique_for_overwrite<std::uint8_t[]>(control_http::max_early_payload);
                preface_.emplace(Output(storage_.get(),control_http::max_early_payload),point(now),point(channel_.deadline));
                stage_=Stage::preface;
                break;
            }
            return true;
        }
        auto consume_plain(Bytes input,std::uint64_t now) -> bool {
            if (stage_==Stage::preface) {
                auto step=preface_->feed(input,point(now));
                if (step.error) return false;
                input=input.subspan(step.consumed);
                if (!step.ready) return input.empty();
                if (auto info=preface_->payload();info && !control_early::parse(*info)) return false;
                app_.emplace(config_,device_,channel_,authority_);
                if (!app_->start()) return false;
                auto prefix=preface_->prefix();
                if (!prefix.empty() && !app_->input(prefix)) return false;
                preface_.reset();
                storage_.reset();
                stage_=Stage::application;
                config_.connected=true;
            }
            return input.empty() || app_->input(input);
        }
        auto read(Event& event) -> int {
            Bytes input(event.input,event.length);
            auto now=event.now_ns;
            if (stage_==Stage::key || stage_==Stage::upgrade) {
                auto response=reply_.read(input,event.kind==NX_MESH_EOF);
                if (!response) return NX_MESH_CLOSE;
                if (!*response) return NX_MESH_IDLE;
                if (stage_==Stage::key) {
                    auto fetched=control_key_fetch::parse_key_response_json(**response);
                    if (!fetched) return NX_MESH_CLOSE;
                    if (!config_.identity->machine.agree(fetched->public_key)) { fatal=true; return NX_MESH_CLOSE; }
                    discovered=fetched->public_key;
                    return NX_MESH_CLOSE;
                }
                stage_=Stage::handshake;
            }
            if (event.kind==NX_MESH_EOF) return NX_MESH_CLOSE;
            if (stage_==Stage::handshake && !finish_handshake(input,now)) return NX_MESH_CLOSE;
            while (!input.empty()) {
                auto step=decoder_.feed(input);
                if (!step || !*step) return NX_MESH_CLOSE;
                input=input.subspan(*step);
                if (!decoder_.ready()) break;
                auto length=records_.open_to(plain_,decoder_.wire());
                if (!length || !decoder_.consume() || !consume_plain(Bytes(plain_).first(*length),now))
                    return NX_MESH_CLOSE;
            }
            return NX_MESH_IDLE;
        }
    public:
        bool fatal=false;
        std::optional<control::ControlPublic> discovered;

        ControlConnection(Config& config,Device& device,Channel& channel,ControlAuthority& authority,
                          std::optional<control::ControlPublic> const& pin,std::uint64_t now)
            : config_(config),device_(device),channel_(channel),authority_(authority),
              stage_(pin ? Stage::upgrade : Stage::key),reply_(*channel.host.http,pin ? Reply::Type::control : Reply::Type::key),
              records_(config.services.keys) {
            if (pin) handshake_.emplace(config.services.port,config.identity->machine,*pin,
                                        control_key_fetch::default_capability_version,point(now),point(channel.deadline));
        }
        ~ControlConnection() { crypto::cleanse(plain_); }
        ControlConnection(ControlConnection const&)=delete;
        auto operator=(ControlConnection const&) -> ControlConnection& = delete;
        auto failed() const noexcept -> bool { return fatal || (app_ && app_->fatal); }
        auto deadline() const noexcept -> std::uint64_t { return app_ ? app_->deadline() : channel_.deadline; }
        auto event(Event& event,auto&& install) -> int {
            if (event.now_ns>=deadline()) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_WRITE) {
                if (stage_==Stage::key || stage_==Stage::upgrade) return send_request(event);
                if (!app_) return NX_MESH_IDLE;
                if (!app_->drive(event.now_ns,install) || event.capacity<control::max_record_wire) return NX_MESH_CLOSE;
                auto plain=Output(event.output+control::record_header_size,control::max_record_plaintext);
                std::size_t written{};
                if (!app_->output(plain,written) || written>plain.size()) return NX_MESH_CLOSE;
                if (!written) return NX_MESH_IDLE;
                auto n=records_.seal_to({event.output,event.capacity},plain.first(written));
                if (!n) return NX_MESH_CLOSE;
                event.written=*n;
                return NX_MESH_TRANSFER;
            }
            if (event.kind==NX_MESH_SENT) {
                if (records_.send_pending() && !records_.sent()) return NX_MESH_CLOSE;
                return NX_MESH_IDLE;
            }
            if (event.kind!=NX_MESH_INPUT && event.kind!=NX_MESH_EOF) return NX_MESH_CLOSE;
            auto result=read(event);
            if (result==NX_MESH_CLOSE || (app_ && !app_->drive(event.now_ns,install))) return NX_MESH_CLOSE;
            if (app_) channel_.wake();
            return NX_MESH_IDLE;
        }
    };
}
