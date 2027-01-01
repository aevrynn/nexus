#include <jni.h>

import std;
import crypto;
import diagnostics.udp_probe;
import policy.explain;
import encoding.json;
import provider;
import provider.workspace_compose;

namespace {
    // JNI's String functions use modified UTF-8. The wire and file codecs use UTF-8,
    // including non-BMP names and embedded NULs.
    struct PendingException {};

    auto bytes(JNIEnv* env, jbyteArray input) -> std::string {
        if (!input) return {};
        auto size = env->GetArrayLength(input);
        std::string out;
        out.resize_and_overwrite(static_cast<std::size_t>(size), [=](char* dst, std::size_t) noexcept {
            if (size) env->GetByteArrayRegion(input, 0, size, reinterpret_cast<jbyte*>(dst));
            return static_cast<std::size_t>(size);
        });
        if (env->ExceptionCheck()) throw PendingException{};
        return out;
    }

    auto strings(JNIEnv* env, jobjectArray inputs) -> std::vector<std::string> {
        std::vector<std::string> result;
        if (!inputs) return result;
        auto n = env->GetArrayLength(inputs);
        result.reserve(n);
        for (jsize i = 0; i < n; ++i) {
            auto item = static_cast<jbyteArray>(env->GetObjectArrayElement(inputs, i));
            if (env->ExceptionCheck()) throw PendingException{};
            result.push_back(bytes(env, item));
            env->DeleteLocalRef(item);
        }
        return result;
    }

    struct Passphrase {
        std::string data;
        ~Passphrase() {
            crypto::cleanse({reinterpret_cast<std::uint8_t*>(data.data()), data.size()});
        }
    };

    auto respond(JNIEnv* env, auto&& operation) noexcept -> jbyteArray {
        try {
            auto json = operation();
            if (json.size() > static_cast<std::size_t>(std::numeric_limits<jsize>::max()))
                throw std::length_error("workspace result too large");
            auto size = static_cast<jsize>(json.size());
            auto out = env->NewByteArray(size);
            if (out && size) env->SetByteArrayRegion(out, 0, size, reinterpret_cast<jbyte const*>(json.data()));
            return out;
        } catch (...) {
            if (!env->ExceptionCheck()) {
                if (auto ex = env->FindClass("java/lang/IllegalStateException"))
                    env->ThrowNew(ex, "Native workspace operation failed");
            }
            return nullptr;
        }
    }
}

extern "C" {
    JNIEXPORT jboolean JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_hasTailscaleEndpoint(
        JNIEnv* env, jobject, jbyteArray kdl) {
        try {
            return provider::has_userspace_tailscale_endpoint(bytes(env, kdl)) ? JNI_TRUE : JNI_FALSE;
        } catch (...) {
            if (!env->ExceptionCheck()) {
                if (auto ex = env->FindClass("java/lang/IllegalStateException"))
                    env->ThrowNew(ex, "Could not inspect the published VPN configuration");
            }
            return JNI_FALSE;
        }
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_compose(
        JNIEnv* env, jobject, jbyteArray workspace, jbyteArray host, jbyteArray secrets,
        jbyteArray active, jobjectArray previous) {
        return respond(env, [&] {
            return provider::serialize_compose_result_json(provider::compose_workspace(
                bytes(env, workspace), bytes(env, host), {
                    .secrets_dir = bytes(env, secrets), .active_profile_id = bytes(env, active),
                    .previous_secret_files = strings(env, previous), .gc_orphan_secrets = previous != nullptr,
                }));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_composeRaw(
        JNIEnv* env, jobject, jbyteArray kdl, jbyteArray host, jbyteArray secrets, jbyteArray workspace,
        jboolean untrusted, jboolean override_dns) {
        return respond(env, [&] {
            return provider::serialize_compose_result_json(provider::compose_raw_kdl_override(
                bytes(env, kdl), bytes(env, host), {
                    .secrets_dir = bytes(env, secrets), .untrusted_raw_kdl = untrusted != 0, .override_dns = override_dns != 0,
                }, bytes(env, workspace)));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_refresh(
        JNIEnv* env, jobject, jbyteArray workspace, jbyteArray subscription, jbyteArray payload, jlong now_ms) {
        return respond(env, [&] {
            return provider::serialize_refresh_result_json(provider::refresh_workspace_subscription(
                bytes(env, workspace), bytes(env, payload), {.subscription_id = bytes(env, subscription), .now_ms = now_ms}));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_importOvpn(
        JNIEnv* env, jobject, jbyteArray document, jbyteArray secrets) {
        return respond(env, [&] {
            auto nodes = provider::convert_config_to_nodes_json(
                bytes(env, document), {.format = provider::ProviderFormat::ovpn, .secrets_dir = bytes(env, secrets)});
            if (!nodes) return std::string{"{\"errors\":["} + encoding::json_quote(nodes.error()) + "]}";
            return std::move(nodes->first);
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_exportShare(
        JNIEnv* env, jobject, jbyteArray workspace, jobjectArray targets) {
        return respond(env, [&] {
            return provider::serialize_share_export_result_json(
                provider::export_workspace_share(bytes(env, workspace), strings(env, targets)));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_importShare(
        JNIEnv* env, jobject, jbyteArray workspace, jbyteArray uri, jbyteArray subscription) {
        return respond(env, [&] {
            return provider::serialize_share_import_result_json(
                provider::import_workspace_share(bytes(env, workspace), bytes(env, uri), bytes(env, subscription)));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_seal(
        JNIEnv* env, jobject, jbyteArray workspace, jbyteArray passphrase, jbyteArray label, jbyteArray secrets) {
        return respond(env, [&] {
            Passphrase key{bytes(env, passphrase)};
            return provider::serialize_sync_seal_result_json(
                provider::seal_workspace_sync(bytes(env, workspace), key.data, bytes(env, label), bytes(env, secrets)));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_open(
        JNIEnv* env, jobject, jbyteArray envelope, jbyteArray passphrase, jbyteArray secrets) {
        return respond(env, [&] {
            Passphrase key{bytes(env, passphrase)};
            return provider::serialize_sync_open_result_json(
                provider::open_workspace_sync(bytes(env, envelope), key.data, bytes(env, secrets)));
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_explain(
        JNIEnv* env, jobject, jbyteArray path, jbyteArray inbound, jbyteArray target, jbyteArray mode) {
        return respond(env, [&] {
            auto option = "route-mode=" + bytes(env, mode);
            std::array<std::string_view, 1> metadata{option};
            auto result = diagnostics::explain_file(
                bytes(env, path), bytes(env, inbound), "tcp", bytes(env, target), metadata);
            if (!result) return std::string{"{\"error\":"} + encoding::json_quote(result.error()) + "}";
            std::string json = "{\"dns\":" + encoding::json_quote(result->dns) +
                ",\"action\":" + encoding::json_quote(result->action) +
                ",\"outbound\":" + encoding::json_quote(result->outbound);
            if (result->rule_index) json += ",\"ruleIndex\":" + std::to_string(*result->rule_index);
            json += '}';
            return json;
        });
    }

    JNIEXPORT jbyteArray JNICALL Java_org_nexus_android_bridge_workspace_WorkspaceNative_probe(
        JNIEnv* env, jobject, jbyteArray kind, jbyteArray target, jbyteArray proxy, jint timeout_ms, jint attempts) {
        return respond(env, [&] {
            return diagnostics::serialize_udp_probe_json(diagnostics::run_udp_probe({
                .kind = bytes(env, kind), .target = bytes(env, target), .socks5_proxy = bytes(env, proxy),
                .timeout_ms = static_cast<std::uint32_t>(timeout_ms), .attempts = static_cast<std::uint32_t>(attempts),
            }));
        });
    }
}
