# Fish shell completions for nexus CLI

set -l nexus_top run check rule control state generate tools workspace convert-config provider system-proxy service version

complete -c nexus -f
complete -c nexus -s D -l directory -r -d "Change working directory"
complete -c nexus -s V -l version -d "Print Nexus version"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a run -d "Run proxy server from KDL configuration"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a check -d "Validate KDL configuration"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a rule -d "Convert, merge, explain, fetch, or watch rule sets"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a control -d "Send NEXUS/1 commands over control socket"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a state -d "Inspect, clear caches, or reset state"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a generate -d "Generate UUIDs, keys, and certificates"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a tools -d "Run network diagnostic tools"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a workspace -d "Compose and synchronize workspace configs"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a convert-config -d "Convert external proxy/URI configs to Nexus KDL"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a provider -d "Inspect or sync proxy providers"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a system-proxy -d "Manage OS system proxy settings"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a service -d "Manage systemd, launchd, or Windows service"
complete -c nexus -n "not __fish_seen_subcommand_from $nexus_top" -a version -d "Print Nexus version and build features"

# run & check
complete -c nexus -n "__fish_seen_subcommand_from run check" -s c -l config -r -F -d "KDL configuration file"
complete -c nexus -n "__fish_seen_subcommand_from run check" -s C -l config-dir -r -d "KDL configuration directory"
complete -c nexus -n "__fish_seen_subcommand_from run check" -l host-override -r -F -d "Host override KDL file"
complete -c nexus -n "__fish_seen_subcommand_from run" -l traffic-stats -d "Enable traffic counters"
complete -c nexus -n "__fish_seen_subcommand_from check" -l print-merged -d "Print merged KDL"
complete -c nexus -n "__fish_seen_subcommand_from run check" -l help -d "Show help"

# rule
complete -c nexus -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a convert -d "Convert rule format (kdl/beve/nxmm/srs/json/text)"
complete -c nexus -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a merge -d "Merge multiple rule sets"
complete -c nexus -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a explain -d "Explain routing decision"
complete -c nexus -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a fetch -d "Fetch remote ruleset"
complete -c nexus -n "__fish_seen_subcommand_from rule; and not __fish_seen_subcommand_from convert merge explain fetch watch" -a watch -d "Watch and refresh remote ruleset"
complete -c nexus -n "__fish_seen_subcommand_from rule" -l sha256 -r -d "Expected SHA-256 digest"
complete -c nexus -n "__fish_seen_subcommand_from rule" -l cache-dir -r -d "Cache directory"
complete -c nexus -n "__fish_seen_subcommand_from rule" -l ruleset-cache-max-bytes -r -d "Max cache bytes"
complete -c nexus -n "__fish_seen_subcommand_from rule" -l offline-cache -d "Allow offline cache"
complete -c nexus -n "__fish_seen_subcommand_from rule" -l overwrite -d "Overwrite output file"
complete -c nexus -n "__fish_seen_subcommand_from rule" -l lenient -d "Allow lenient conversion"

# control
complete -c nexus -n "__fish_seen_subcommand_from control" -l server-uid -r -d "Expected server UID"
for cmd in status mode connections connection close close-any close-all select probe probe-outbound probe-result group-health user-usage reload clear-cache flush-fakeip dns-query dns-query-result network-change operation events logs diagnostics log-level
    complete -c nexus -n "__fish_seen_subcommand_from control" -a $cmd
end

# state
complete -c nexus -n "__fish_seen_subcommand_from state; and not __fish_seen_subcommand_from inspect clear-cache reset" -a inspect -d "Inspect durable state"
complete -c nexus -n "__fish_seen_subcommand_from state; and not __fish_seen_subcommand_from inspect clear-cache reset" -a clear-cache -d "Clear DNS or ruleset cache"
complete -c nexus -n "__fish_seen_subcommand_from state; and not __fish_seen_subcommand_from inspect clear-cache reset" -a reset -d "Reset fakeip or selectors state"
complete -c nexus -n "__fish_seen_subcommand_from state" -s c -l config -r -F -d "KDL configuration file"
complete -c nexus -n "__fish_seen_subcommand_from state" -l dns -d "Clear DNS cache"
complete -c nexus -n "__fish_seen_subcommand_from state" -l rulesets -d "Clear ruleset cache"
complete -c nexus -n "__fish_seen_subcommand_from state" -l target -r -a "fakeip selectors" -d "Reset target"
complete -c nexus -n "__fish_seen_subcommand_from state" -l confirm -d "Confirm destructive reset"

# generate, tools, workspace
complete -c nexus -n "__fish_seen_subcommand_from generate; and not __fish_seen_subcommand_from uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair" -a "uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair"
complete -c nexus -n "__fish_seen_subcommand_from tools; and not __fish_seen_subcommand_from fetch connect stun udp-probe" -a "fetch connect stun udp-probe"
complete -c nexus -n "__fish_seen_subcommand_from workspace; and not __fish_seen_subcommand_from compose refresh-subscription export-share import-share seal-sync open-sync" -a "compose refresh-subscription export-share import-share seal-sync open-sync"
complete -c nexus -n "__fish_seen_subcommand_from workspace; and __fish_seen_subcommand_from refresh-subscription" -l format -r -a "auto uri base64 clash sing-box sip008 ovpn" -d "Subscription format"

# convert-config, provider, system-proxy, service, version
complete -c nexus -n "__fish_seen_subcommand_from convert-config" -l from -r -a "auto uri base64 clash sing-box sip008 ovpn" -d "Source format"
complete -c nexus -n "__fish_seen_subcommand_from convert-config" -s o -l output -r -F -d "Output KDL path"
complete -c nexus -n "__fish_seen_subcommand_from convert-config" -l emit-nodes-json -d "Emit portable nodes JSON"
complete -c nexus -n "__fish_seen_subcommand_from convert-config" -l secrets-dir -r -d "Secrets directory"
complete -c nexus -n "__fish_seen_subcommand_from convert-config" -l inline-placeholders -d "Emit inline placeholders"
complete -c nexus -n "__fish_seen_subcommand_from convert-config" -l ca-file -r -F -d "Fallback CA file"
complete -c nexus -n "__fish_seen_subcommand_from provider; and not __fish_seen_subcommand_from inspect sync" -a "inspect sync"
complete -c nexus -n "__fish_seen_subcommand_from provider" -s c -l config -r -F -d "KDL configuration file"
complete -c nexus -n "__fish_seen_subcommand_from provider" -s C -l config-dir -r -d "KDL configuration directory"
complete -c nexus -n "__fish_seen_subcommand_from provider" -l offline-cache -d "Allow offline cache"
complete -c nexus -n "__fish_seen_subcommand_from provider" -s o -l output -r -F -d "Output KDL path"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy; and not __fish_seen_subcommand_from status on off" -a "status on off"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l host -r -d "Proxy host"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l port -r -d "HTTP proxy port"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l http-port -r -d "HTTP proxy port"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l socks-port -r -d "SOCKS proxy port"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l bypass -r -d "Bypass list"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l pac-url -r -d "PAC URL"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l dry-run -d "Preview changes"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l shell-env -d "Emit shell export/unset lines"
complete -c nexus -n "__fish_seen_subcommand_from system-proxy" -l json -d "JSON output"
complete -c nexus -n "__fish_seen_subcommand_from service; and not __fish_seen_subcommand_from install uninstall start stop restart status" -a "install uninstall start stop restart status"
complete -c nexus -n "__fish_seen_subcommand_from service" -l config -r -F -d "KDL configuration file"
complete -c nexus -n "__fish_seen_subcommand_from service" -l description -r -d "Service description"
complete -c nexus -n "__fish_seen_subcommand_from service" -l render-target -r -a "systemd launchd windows native" -d "Preview target"
complete -c nexus -n "__fish_seen_subcommand_from version" -l json -d "JSON output"
