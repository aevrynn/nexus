export module cli.commands;
import std;

export namespace cli {
    inline constexpr std::string_view version = "0.1.0";
#ifdef NEXUS_CLIENT_ONLY
    inline constexpr std::string_view runtime_binary = "nxp";
#else
    inline constexpr std::string_view runtime_binary = "nxd";
#endif
#ifdef NEXUS_SPLIT_TOOLS
    inline constexpr std::string_view management_binary = "nxc";
#else
    inline constexpr std::string_view management_binary = runtime_binary;
#endif

    // Shared by the standalone tools and the combined development CLI.
    struct Usage {
        std::string_view text;
        std::string_view program = management_binary;
        friend auto operator<<(std::ostream& out, Usage usage) -> std::ostream& {
            auto rest = usage.text;
            while (true) {
                auto pos = rest.find("{}");
                if (pos == rest.npos) return out << rest;
                out << rest.substr(0, pos) << usage.program;
                rest.remove_prefix(pos + 2);
            }
        }
    };

    struct Command {
        std::string_view name;
        int (*run)(int, char**);
    };
    using Commands = std::span<Command const>;

    auto run_commands(int argc, char** argv, std::string_view program,
                      Commands primary, Commands extra = {}) -> int;
    auto version_options(int argc, char** argv, std::string_view program) -> std::expected<bool, int>;

    inline auto find_command(Commands commands, std::string_view name) -> Command const* {
        for (auto const& command : commands)
            if (command.name == name) return &command;
        return nullptr;
    }

    inline void list_commands(std::ostream& out, Commands commands) {
        for (auto const& command : commands) out << "  " << command.name << '\n';
    }
}
