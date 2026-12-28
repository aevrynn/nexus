export module cli.commands;
import std;

export namespace cli {
    struct Command {
        std::string_view name;
        int (*run)(int, char**);
    };
    using Commands = std::span<Command const>;

    inline auto find_command(Commands commands, std::string_view name) -> Command const* {
        for (auto const& command : commands)
            if (command.name == name) return &command;
        return nullptr;
    }

    inline void list_commands(std::ostream& out, Commands commands) {
        for (auto const& command : commands) out << "  " << command.name << '\n';
    }
}
