#pragma once

namespace hy2_test {
    namespace h = hy2_plugin;
    namespace qa = relay::quic_app;

    struct CoverExchange {
        h::Response response;
        qa::Document request;
        std::map<std::string,std::string> fields;
        std::string body;
        bool fetch{}, end{};
        nx_quic_forward_v1 host{
            .fetch=[](void* p,std::int64_t,nx_quic_document const* doc) -> int {
                auto& self = *static_cast<CoverExchange*>(p);
                self.fetch = true;
                if (doc->path.size) self.request.path = h::text(doc->path);
                if (doc->origin.size) self.request.host = h::text(doc->origin);
                if (doc->request.size) self.request.request = h::text(doc->request);
                self.request.port = doc->port;
                self.request.head = doc->head;
                self.request.secure = doc->secure;
                return NX_QUIC_OK;
            }
        };
        nx_quic_port_v1 port{
            .context=this,
            .headers=[](void* p,std::int64_t,nx_h3_field const* fields,std::size_t count,std::uint32_t flags) -> int {
                auto& self = *static_cast<CoverExchange*>(p);
                for (auto const& f : std::span(fields,count))
                    self.fields.emplace(std::string(f.name,f.name_size),std::string(f.value,f.value_size));
                self.end = flags & NX_QUIC_END;
                return NX_QUIC_OK;
            },
            .write=[](void* p,std::int64_t,nx_quic_bytes data,std::uint32_t flags,std::size_t* accepted) -> int {
                auto& self = *static_cast<CoverExchange*>(p);
                self.body = h::text(data);
                self.end = flags & NX_QUIC_END;
                *accepted = data.size;
                return NX_QUIC_OK;
            },
            .forward=&host
        };
        auto start(h::Cover const& config,std::string_view method,std::string_view path) -> bool {
            std::array fields{h::field(":method",method),h::field(":path",path),
                h::field(":authority","client.example.com"),h::field("hysteria-auth","test")};
            return !response.start(config,port,0,fields);
        }
        auto finish(h::Cover const& config,qa::document::Response const& reply) -> bool {
            return !response.finish(config,port,0,reply.status,reply.metadata,h::view(reply.body)) && end;
        }
    };
}
