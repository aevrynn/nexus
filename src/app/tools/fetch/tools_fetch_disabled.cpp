// Disabled entry stub when nxc is built without the http-client feature.
import std;
import cli.commands;

extern "C" auto nexus_tools_fetch_entry(int, char**) -> int {
    std::cerr << cli::management_binary << " tools fetch requires the http-client build feature\n";
    return 1;
}
