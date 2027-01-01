# Fish shell completions for nxd CLI

set -l nxd_top version
set -a nxd_top run check
set -a nxd_top rule control state generate tools service dashboard

complete -c nxd -f
complete -c nxd -s D -l directory -r -d "Change working directory"
complete -c nxd -s V -l version -d "Print Nexus version"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a run -d "Run proxy server from KDL configuration"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a check -d "Validate KDL configuration"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a dashboard -d "Export dashboard assets"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a rule -d "Convert, merge, explain, fetch, or watch rule sets"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a control -d "Send NEXUS/1 commands over control socket"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a state -d "Inspect, clear caches, or reset state"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a generate -d "Generate UUIDs, keys, and certificates"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a tools -d "Run network diagnostic tools"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a service -d "Manage systemd, launchd, or Windows service"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a version -d "Print Nexus version and build features"

# run & check
complete -c nxd -n "__fish_seen_subcommand_from run check" -s c -l config -r -F -d "KDL configuration file"
complete -c nxd -n "__fish_seen_subcommand_from run check" -s C -l config-dir -r -d "KDL configuration directory"
complete -c nxd -n "__fish_seen_subcommand_from run check" -l host-override -r -F -d "Host override KDL file"
complete -c nxd -n "__fish_seen_subcommand_from run" -l traffic-stats -d "Enable traffic counters"
complete -c nxd -n "__fish_seen_subcommand_from check" -l print-merged -d "Print merged KDL"
complete -c nxd -n "__fish_seen_subcommand_from run check" -l help -d "Show help"

complete -c nxd -n "__fish_seen_subcommand_from dashboard; and not __fish_seen_subcommand_from export" -a export -d "Write dashboard assets to a new directory"
complete -c nxd -n "__fish_seen_subcommand_from dashboard; and __fish_seen_subcommand_from export" -a "(__fish_complete_directories)"
complete -c nxd -n "__fish_seen_subcommand_from dashboard" -l help -d "Show help"

# rule
complete -c nxd -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a convert -d "Convert rule format (kdl/beve/nxmm/srs/json/text)"
complete -c nxd -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a merge -d "Merge multiple rule sets"
complete -c nxd -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a explain -d "Explain routing decision"
complete -c nxd -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a fetch -d "Fetch remote ruleset"
complete -c nxd -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a watch -d "Watch and refresh remote ruleset"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l sha256 -r -d "Expected SHA-256 digest"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l cache-dir -r -d "Cache directory"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l ruleset-cache-max-bytes -r -d "Max cache bytes"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l offline-cache -d "Allow offline cache"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l clear-cache -r -d "Clear ruleset cache directory"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l overwrite -d "Overwrite output file"
complete -c nxd -n "__fish_seen_subcommand_from rule" -l lenient -d "Allow lenient conversion"

# control
complete -c nxd -n "__fish_seen_subcommand_from control" -l server-uid -r -d "Expected server UID"
for cmd in status mode connections connection close close-any close-all select probe probe-outbound probe-batch probe-result group-health user-usage reload clear-cache flush-fakeip dns-query dns-query-result network-change operation events logs diagnostics log-level
    complete -c nxd -n "__fish_seen_subcommand_from control" -a $cmd
end

# state
complete -c nxd -n "__fish_seen_subcommand_from state; and not __fish_seen_subcommand_from inspect clear-cache reset" -a inspect -d "Inspect durable state"
complete -c nxd -n "__fish_seen_subcommand_from state; and not __fish_seen_subcommand_from inspect clear-cache reset" -a clear-cache -d "Clear DNS or ruleset cache"
complete -c nxd -n "__fish_seen_subcommand_from state; and not __fish_seen_subcommand_from inspect clear-cache reset" -a reset -d "Reset fakeip or selectors state"
complete -c nxd -n "__fish_seen_subcommand_from state" -l config -r -F -d "KDL configuration file"
complete -c nxd -n "__fish_seen_subcommand_from state" -l dns -d "Clear DNS cache"
complete -c nxd -n "__fish_seen_subcommand_from state" -l rulesets -d "Clear ruleset cache"
complete -c nxd -n "__fish_seen_subcommand_from state" -l target -r -a "fakeip selectors" -d "Reset target"
complete -c nxd -n "__fish_seen_subcommand_from state" -l confirm -d "Confirm destructive reset"

# generate, tools
complete -c nxd -n "__fish_seen_subcommand_from generate; and not __fish_seen_subcommand_from uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair" -a "uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair"
complete -c nxd -n "__fish_seen_subcommand_from tools; and not __fish_seen_subcommand_from fetch connect" -a "fetch connect"
# service
complete -c nxd -n "__fish_seen_subcommand_from service; and not __fish_seen_subcommand_from install uninstall start stop restart status" -a "install uninstall start stop restart status"
complete -c nxd -n "__fish_seen_subcommand_from service" -s c -l config -r -F -d "KDL configuration file"
complete -c nxd -n "__fish_seen_subcommand_from service" -l name -r -d "Service name"
complete -c nxd -n "__fish_seen_subcommand_from service" -l description -r -d "Service description"
complete -c nxd -n "__fish_seen_subcommand_from service" -l binary -r -F -d "Binary path"
complete -c nxd -n "__fish_seen_subcommand_from service" -l workdir -r -d "Working directory"
complete -c nxd -n "__fish_seen_subcommand_from service" -l log -r -F -d "Log path"
complete -c nxd -n "__fish_seen_subcommand_from service" -l user -d "Use user-scope service manager"
complete -c nxd -n "__fish_seen_subcommand_from service" -l output-dir -r -d "Output directory"
complete -c nxd -n "__fish_seen_subcommand_from service" -l render-target -r -a "systemd launchd windows native" -d "Preview target"
complete -c nxd -n "__fish_seen_subcommand_from service" -l dry-run -d "Preview changes"
complete -c nxd -n "__fish_seen_subcommand_from service" -l json -d "JSON output"
complete -c nxd -n "__fish_seen_subcommand_from version" -l json -d "JSON output"
