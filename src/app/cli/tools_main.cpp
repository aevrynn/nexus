import std;
import cli.commands;

auto nexus_management_commands() -> cli::Commands;

namespace {
    auto print_version(int argc, char** argv) -> int {
        auto json = cli::version_options(argc, argv, cli::management_binary);
        if (!json) return json.error();
        if (*json) {
            std::cout << "{\"name\":\"" << cli::management_binary << "\",\"version\":\"" << cli::version
                      << "\",\"features\":[\"management\"]}\n";
        } else {
            std::cout << cli::management_binary << ' ' << cli::version << '\n';
        }
        return 0;
    }
}

int main(int argc, char** argv) {
    constexpr cli::Command primary[] = {{"version", print_version}};
    return cli::run_commands(argc, argv, cli::management_binary, primary, nexus_management_commands());
}
