module tls.fingerprint;
import std;
import crypto;
import tls.hybrid;
import tls.signature;
import tls.certificate_compression;
import crypto.ecdh;
import tls.browser_profiles;
import tls.browser_extensions;

namespace tls {
    namespace {
        using detail::Random;
        using detail::add_browser_extensions;
        auto prepend(Extension& extension,std::uint16_t value,bool vector8=false) -> void {
            auto header=vector8 ? 1u : 2u;
            extension.data.insert(extension.data.begin()+header,{static_cast<std::uint8_t>(value>>8),static_cast<std::uint8_t>(value)});
            auto size=extension.data.size()-header;
            if (vector8) extension.data[0]=static_cast<std::uint8_t>(size);
            else { extension.data[0]=static_cast<std::uint8_t>(size>>8); extension.data[1]=static_cast<std::uint8_t>(size); }
        }
        auto order_extensions(std::vector<Extension>& extensions,std::span<std::uint16_t const> order) -> void {
            std::vector<Extension> reordered;
            reordered.reserve(extensions.size());
            auto take=[&](std::uint16_t type) {
                for (auto& ext:extensions) {
                    if (ext.type==type && ext.type!=0xffffu) {
                        reordered.push_back(std::move(ext));
                        ext.type=0xffffu;
                    }
                }
            };
            for (auto type:order) take(type);
            for (auto& ext:extensions) if (ext.type!=0xffffu) reordered.push_back(std::move(ext));
            extensions=std::move(reordered);
        }
    }
}

namespace tls {
    namespace {
        auto validate_single_fingerprint(std::optional<std::string_view> name,std::span<std::string_view const> alpn,
            FingerprintConfig config,HandshakeTransport transport,
            std::optional<std::span<std::uint8_t const>> parameters,std::optional<std::uint16_t> required_signature,bool real_ech)
            -> std::expected<void,FingerprintError> {
            using E=FingerprintError;
            (void)real_ech;
            auto spec=browser_preset_spec(config.profile);
            if (!spec.valid) return std::unexpected(E::invalid_policy);
            if ((config.shares!=FingerprintShares::x25519 && config.shares!=FingerprintShares::hybrid && config.shares!=FingerprintShares::dual && config.shares!=FingerprintShares::retry) ||
                (transport!=HandshakeTransport::tcp && transport!=HandshakeTransport::quic) ||
                (transport==HandshakeTransport::tcp && parameters) || (transport==HandshakeTransport::quic && (!parameters || alpn.empty())) ||
                (parameters && parameters->size()>12000) || config.pad_to>16000) return std::unexpected(E::invalid_policy);
            if (config.record_size_limit && (transport!=HandshakeTransport::tcp || *config.record_size_limit<64 || *config.record_size_limit>16385)) return std::unexpected(E::invalid_policy);
            if (spec.browser) {
                if (config.cipher_count==3 && config.cipher_order==std::array<std::uint16_t,3>{0x1301,0x1302,0x1303}) {
                    config.cipher_order=spec.ciphers; config.cipher_count=spec.cipher_count;
                }
                if (config.signature_count==3 && config.signature_order==std::array<std::uint16_t,10>{0x0804,0x0403,0x0807,0x0805,0x0806,0x0503,0x0603}) {
                    config.signature_order=spec.signatures; config.signature_count=spec.sig_count;
                }
                if (!config.record_size_limit && transport==HandshakeTransport::tcp && spec.default_rsl)
                    config.record_size_limit=spec.default_rsl;
            }
            if (!config.cipher_count || config.cipher_count>config.cipher_order.size()) return std::unexpected(E::invalid_policy);
            auto suites=std::span(config.cipher_order).first(config.cipher_count);
            for (std::size_t index=0;index<suites.size();++index) {
                auto suite=suites[index];
                if ((suite!=0x1301 && suite!=0x1302 && suite!=0x1303) ||
                    std::ranges::contains(suites.first(index),suite)) return std::unexpected(E::invalid_policy);
            }
            if (!config.signature_count || config.signature_count>config.signature_order.size()) return std::unexpected(E::invalid_policy);
            if (required_signature &&
                !std::ranges::contains(std::span(config.signature_order).first(config.signature_count),*required_signature)) {
                if (config.signature_count==config.signature_order.size()) return std::unexpected(E::invalid_policy);
                config.signature_order[config.signature_count++]=*required_signature;
            }
            auto signatures=std::span(config.signature_order).first(config.signature_count);
            for (std::size_t index=0;index<signatures.size();++index)
                if (!signature_parameters(signatures[index]) || std::ranges::contains(signatures.first(index),signatures[index])) return std::unexpected(E::invalid_policy);
            auto x=config.shares==FingerprintShares::x25519;
            std::array<std::uint16_t,2> groups=x ? std::array<std::uint16_t,2>{29,x25519_mlkem768_group} : std::array<std::uint16_t,2>{x25519_mlkem768_group,29};
            if (config.group_count>config.group_order.size() || config.key_share_count>config.key_share_groups.size()) return std::unexpected(E::invalid_policy);
            auto offered_groups=config.group_count ? std::span(config.group_order).first(config.group_count) : std::span<std::uint16_t const>(groups);
            if (!validate_client_hello_params(name,alpn,offered_groups)) return std::unexpected(E::invalid_hello);
            std::size_t key_share_bytes=0;
            if (config.group_count) {
                std::size_t position=0;
                for (std::size_t i=0;i<config.key_share_count;++i) {
                    auto value=config.key_share_groups[i];
                    while(position<offered_groups.size() && offered_groups[position]!=value) ++position;
                    if (position==offered_groups.size()) return std::unexpected(E::invalid_policy);
                    auto share_len=value==29 ? std::size_t{32} : value==0x11ec ? std::size_t{1216} : crypto::nist_curve(value)->public_size();
                    key_share_bytes+=4+share_len;
                    ++position;
                }
            } else if (config.shares!=FingerprintShares::retry) {
                key_share_bytes+=4+(groups[0]==29 ? 32u : 1216u);
                if (config.shares==FingerprintShares::dual) key_share_bytes+=4+(groups[1]==29 ? 32u : 1216u);
            }
            if (config.pad_to && (transport==HandshakeTransport::tcp || !spec.browser)) {
                auto overhead=4u+(transport==HandshakeTransport::tcp ? 5u : 0u);
                if (config.pad_to<=overhead || config.pad_to-overhead>16000u) return std::unexpected(E::invalid_policy);
            }
            std::size_t alpn_bytes=0;
            for (auto id : alpn) alpn_bytes+=id.size()+1;
            std::size_t estimated=128+(name ? name->size()+9 : 0)+alpn_bytes+key_share_bytes+(parameters ? parameters->size()+4 : 0);
            if (estimated>16000u) return std::unexpected(E::too_large);
            return {};
        }
    }

    auto validate_fingerprint_config(std::optional<std::string_view> name,std::span<std::string_view const> alpn,
        FingerprintConfig const& input_config,HandshakeTransport transport,
        std::optional<std::span<std::uint8_t const>> parameters,std::optional<std::uint16_t> required_signature,bool real_ech)
        -> std::expected<void,FingerprintError> {
        if (input_config.profile==Fingerprint::random) {
            static constexpr std::array<Fingerprint,7> pool{
                Fingerprint::chrome,Fingerprint::firefox,Fingerprint::safari,
                Fingerprint::ios,Fingerprint::android,Fingerprint::edge,Fingerprint::tls13_randomized
            };
            for (auto preset : pool) {
                auto candidate=input_config;
                candidate.profile=preset;
                if (auto ok=validate_single_fingerprint(name,alpn,candidate,transport,parameters,required_signature,real_ech); !ok)
                    return ok;
            }
            return {};
        }
        return validate_single_fingerprint(name,alpn,input_config,transport,parameters,required_signature,real_ech);
    }

    auto make_fingerprint_hello(std::optional<std::string_view> name,std::span<std::string_view const> alpn,
        FingerprintConfig const& input_config,HandshakeTransport transport,
        std::optional<std::span<std::uint8_t const>> parameters,std::optional<std::uint16_t> required_signature,bool real_ech)
        -> std::expected<FingerprintHello,FingerprintError> {
        using E=FingerprintError;
        Random random;
        FingerprintConfig config=input_config;
        if (config.profile==Fingerprint::random) {
            static constexpr std::array<Fingerprint,7> pool{
                Fingerprint::chrome,Fingerprint::firefox,Fingerprint::safari,
                Fingerprint::ios,Fingerprint::android,Fingerprint::edge,Fingerprint::tls13_randomized
            };
            auto picked=random.sample(static_cast<std::uint16_t>(pool.size()));
            if (!picked) return std::unexpected(E::random_error);
            config.profile=pool[*picked];
        }
        auto spec=browser_preset_spec(config.profile);
        if (!spec.valid) return std::unexpected(E::invalid_policy);
        if ((config.shares!=FingerprintShares::x25519 && config.shares!=FingerprintShares::hybrid && config.shares!=FingerprintShares::dual && config.shares!=FingerprintShares::retry) ||
            (transport!=HandshakeTransport::tcp && transport!=HandshakeTransport::quic) ||
            (transport==HandshakeTransport::tcp && parameters) || (transport==HandshakeTransport::quic && (!parameters || alpn.empty())) ||
            (parameters && parameters->size()>12000) || config.pad_to>16000) return std::unexpected(E::invalid_policy);
        if (config.record_size_limit && (transport!=HandshakeTransport::tcp || *config.record_size_limit<64 || *config.record_size_limit>16385)) return std::unexpected(E::invalid_policy);
        if (spec.browser) {
            if (config.cipher_count==3 && config.cipher_order==std::array<std::uint16_t,3>{0x1301,0x1302,0x1303}) {
                config.cipher_order=spec.ciphers; config.cipher_count=spec.cipher_count;
            }
            if (config.signature_count==3 && config.signature_order==std::array<std::uint16_t,10>{0x0804,0x0403,0x0807,0x0805,0x0806,0x0503,0x0603}) {
                config.signature_order=spec.signatures; config.signature_count=spec.sig_count;
            }
            if (!config.record_size_limit && transport==HandshakeTransport::tcp && spec.default_rsl)
                config.record_size_limit=spec.default_rsl;
        }
        if (!config.cipher_count || config.cipher_count>config.cipher_order.size()) return std::unexpected(E::invalid_policy);
        auto suites=std::span(config.cipher_order).first(config.cipher_count);
        for (std::size_t index=0;index<suites.size();++index) {
            auto suite=suites[index];
            if ((suite!=0x1301 && suite!=0x1302 && suite!=0x1303) ||
                std::ranges::contains(suites.first(index),suite)) return std::unexpected(E::invalid_policy);
        }
        if (!config.signature_count || config.signature_count>config.signature_order.size()) return std::unexpected(E::invalid_policy);
        if (required_signature &&
            !std::ranges::contains(std::span(config.signature_order).first(config.signature_count),*required_signature)) {
            if (config.signature_count==config.signature_order.size()) return std::unexpected(E::invalid_policy);
            config.signature_order[config.signature_count++]=*required_signature;
        }
        auto signatures=std::span(config.signature_order).first(config.signature_count);
        for (std::size_t index=0;index<signatures.size();++index)
            if (!signature_parameters(signatures[index]) || std::ranges::contains(signatures.first(index),signatures[index])) return std::unexpected(E::invalid_policy);
        FingerprintHello result;
        auto x=config.shares==FingerprintShares::x25519;
        std::array<std::uint16_t,2> groups=x ? std::array<std::uint16_t,2>{29,x25519_mlkem768_group} : std::array<std::uint16_t,2>{x25519_mlkem768_group,29};
        if (config.group_count>config.group_order.size() || config.key_share_count>config.key_share_groups.size()) return std::unexpected(E::invalid_policy);
        auto offered_groups=config.group_count ? std::span(config.group_order).first(config.group_count) : std::span<std::uint16_t const>(groups);
        auto hello=make_client_hello(name,alpn,offered_groups);
        if (!hello) return std::unexpected(hello.error()==ClientHelloConfigError::random_error ? E::random_error : E::invalid_hello);
        result.hello=std::move(*hello);
        auto& h=result.hello;
        if (spec.psk_kex_modes) h.extensions.push_back({45,{1,1}});
        if constexpr (certificate_compression_enabled()) {
            if (spec.cert_comp_count>0) {
                std::vector<std::uint8_t> comp{static_cast<std::uint8_t>(2*spec.cert_comp_count)};
                for (std::uint8_t i=0;i<spec.cert_comp_count;++i) {
                    auto id=static_cast<std::uint16_t>(spec.cert_comp[i]);
                    comp.push_back(static_cast<std::uint8_t>(id>>8));
                    comp.push_back(static_cast<std::uint8_t>(id&0xff));
                }
                h.extensions.push_back({certificate_compression_extension,std::move(comp)});
            }
        }
        if (config.record_size_limit) {
            auto value=*config.record_size_limit;
            h.extensions.push_back({28,{static_cast<std::uint8_t>(value>>8),static_cast<std::uint8_t>(value)}});
        }
        h.cipher_suites.assign(suites.begin(),suites.end());
        if (spec.browser && !add_browser_extensions(h,spec,alpn,transport,real_ech,
                config.allow_tls12,random)) return std::unexpected(E::random_error);
        auto legacy_signatures=spec.browser && transport==HandshakeTransport::tcp && config.allow_tls12;
        for (auto& extension:h.extensions) if (extension.type==13) {
            extension.data={0,0};
            auto push_sig=[&](std::uint16_t sig) {
                extension.data.push_back(static_cast<std::uint8_t>(sig>>8));
                extension.data.push_back(static_cast<std::uint8_t>(sig&0xff));
            };
            bool added_0401=false, added_0501=false, added_0601=false;
            for (auto signature:signatures) {
                push_sig(signature);
                if (legacy_signatures && spec.interleave_pkcs1_sigs) {
                    if (signature==0x0804) { push_sig(0x0401); added_0401=true; }
                    else if (signature==0x0805) { push_sig(0x0501); added_0501=true; }
                    else if (signature==0x0806) { push_sig(0x0601); added_0601=true; }
                }
            }
            if (legacy_signatures) {
                if (!added_0401) push_sig(0x0401);
                if (!added_0501) push_sig(0x0501);
                if (!added_0601) push_sig(0x0601);
            }
            auto sig_bytes=extension.data.size()-2;
            extension.data[0]=static_cast<std::uint8_t>(sig_bytes>>8);
            extension.data[1]=static_cast<std::uint8_t>(sig_bytes&0xff);
        }
        if (parameters) h.extensions.push_back({0x39,{parameters->begin(),parameters->end()}});
        if (config.group_count) {
            std::size_t position=0;
            for (std::size_t i=0;i<config.key_share_count;++i) {
                auto value=config.key_share_groups[i];
                while(position<offered_groups.size() && offered_groups[position]!=value) ++position;
                if (position==offered_groups.size()) return std::unexpected(E::invalid_policy);
                result.groups[i]=value; ++position;
            }
            result.group_count=config.key_share_count;
        } else if (config.shares!=FingerprintShares::retry) {
            result.groups[0]=groups[0]; result.group_count=1;
            if (config.shares==FingerprintShares::dual) { result.groups[1]=groups[1]; result.group_count=2; }
        }
        std::vector<KeyShareEntry> shares;
        if (spec.compat_sid && transport==HandshakeTransport::tcp) {
            h.session_id.resize(32);
            if (!crypto::random_bytes(h.session_id)) return std::unexpected(E::random_error);
        }
        if (spec.ext_count) order_extensions(h.extensions,std::span(spec.ext_order).first(spec.ext_count));
        if (spec.grease) {
            std::array<std::uint16_t,6> grease{};
            for (auto& value:grease) { auto sampled=random.grease(); if (!sampled) return std::unexpected(E::random_error); value=*sampled; }
            // Draw uniformly conditioned on distinct extension types. The
            // two extension slots are not independent under this constraint.
            while (grease[4]==grease[5]) {
                auto sampled=random.grease(); if (!sampled) return std::unexpected(E::random_error); grease[5]=*sampled;
            }
            h.cipher_suites.insert(h.cipher_suites.begin(),grease[0]);
            for (auto& extension:h.extensions) {
                if (extension.type==10) prepend(extension,grease[1]);
                if (extension.type==43 && (transport==HandshakeTransport::tcp || spec.browser)) prepend(extension,grease[2],true);
                if (extension.type==13 && spec.grease_sigalgs) prepend(extension,grease[3]);
            }
            shares.push_back({grease[1],{0}});
            h.extensions.insert(h.extensions.begin(),{grease[4],{}});
            h.extensions.push_back({grease[5],{0}});
        }
        for (auto group:result.initial_groups()) shares.push_back({group,std::vector<std::uint8_t>(group==29 ? 32 : group==0x11ec ? 1216 : crypto::nist_curve(group)->public_size())});
        auto encoded=KeyShare::encode_client(shares); if (!encoded) return std::unexpected(E::too_large);
        for (auto& extension:h.extensions) if (extension.type==51) extension.data=std::move(*encoded);
        if (spec.permute) {
            // Fisher-Yates with rejection sampling; no deterministic PRNG seed.
            // Leading and trailing GREASE extension markers retain their bookend slots.
            for (std::size_t index=h.extensions.size()-2;index>1;--index) {
                auto sample=random.sample(static_cast<std::uint16_t>(index)); if (!sample) return std::unexpected(E::random_error);
                std::swap(h.extensions[index],h.extensions[1+*sample]);
            }
        }
        if (config.pad_to && (transport==HandshakeTransport::tcp || !spec.browser)) {
            auto overhead=4+(transport==HandshakeTransport::tcp ? 5 : 0);
            if (config.pad_to<=overhead || !repad_client_hello(h,config.pad_to-overhead,16000)) return std::unexpected(E::invalid_policy);
        } else if (spec.tcp_min_pad && transport==HandshakeTransport::tcp) {
            auto current=h.encoding_size(16000);
            if (!current) return std::unexpected(E::too_large);
            constexpr std::size_t tcp_overhead=9;
            if (*current+tcp_overhead<spec.tcp_min_pad) {
                auto target=std::max(spec.tcp_min_pad-tcp_overhead,*current+4);
                if (!repad_client_hello(h,target,16000)) return std::unexpected(E::too_large);
            }
        }
        if (!h.validate_encoding(16000) || !h.validate_tls13() || !validate_handshake_transport(h,transport)) return std::unexpected(E::too_large);
        return result;
    }
}
