export module plugin.tailscale.derp_types;
import std;
import plugin.tailscale.services;

export namespace tailscale::derp {
    using Key=std::array<std::uint8_t,32>;
    inline constexpr std::size_t header_size=5,key_size=32,nonce_size=24,box_overhead=16;
    inline constexpr std::size_t max_packet_size=65536,max_frame_size=1024*1024,max_client_info_size=256*1024;
    inline constexpr std::array<std::uint8_t,8> magic{0x44,0x45,0x52,0x50,0xf0,0x9f,0x94,0x91};
    inline constexpr unsigned protocol_version=2;
    enum class Type : std::uint8_t {
        server_key=0x01,client_info=0x02,server_info=0x03,send_packet=0x04,recv_packet=0x05,
        keep_alive=0x06,note_preferred=0x07,peer_gone=0x08,peer_present=0x09,forward_packet=0x0a,
        watch_connections=0x10,close_peer=0x11,ping=0x12,pong=0x13,health=0x14,restarting=0x15
    };
    enum class Error { incomplete,too_large,invalid,wrong_type,truncated,closed };
    struct Header { Type type; std::uint32_t length; };
    struct Frame { Type type; std::span<std::uint8_t const> payload; };
    struct Feed { std::size_t consumed=0; std::optional<Error> error; bool ready=false; };
}
