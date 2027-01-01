module;
#include "../../../include/nexus/protocol_mesh.h"
export module relay:mesh_quic;
import std;
import tls.profiles;

export namespace relay::plugin {
    // Executor-confined client engine for non-task Mesh workers. The TLS
    // profile and QUIC session are owned together for the handshake lifetime.
    class MeshQuicConnection {
        struct State;
        std::unique_ptr<State> state_;
        explicit MeshQuicConnection(std::unique_ptr<State>) noexcept;
    public:
        ~MeshQuicConnection();
        MeshQuicConnection(MeshQuicConnection const&) = delete;
        auto operator=(MeshQuicConnection const&) -> MeshQuicConnection& = delete;
        [[nodiscard]] static auto create(tls::ClientProfile profile,nx_socket_address const& local,
            nx_socket_address const& peer,std::uint32_t handshake_ms,nx_quic_event,void* context)
            -> std::unique_ptr<MeshQuicConnection>;
        auto step(std::span<nx_quic_op>,std::uint32_t& delay_ms) noexcept -> bool;
    };
}
