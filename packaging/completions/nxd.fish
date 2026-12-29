# Fish shell completions for nxd CLI

set -l nxd_top version
# @nexus runtime
set -a nxd_top run check
# @nexus tools
set -a nxd_top rule control state generate tools workspace convert-config provider system-proxy service dashboard acme
# @nexus both

complete -c nxd -f
complete -c nxd -s D -l directory -r -d "Change working directory"
complete -c nxd -s V -l version -d "Print Nexus version"
# @nexus runtime
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a run -d "Run proxy server from KDL configuration"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a check -d "Validate KDL configuration"
# @nexus tools
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a dashboard -d "Export dashboard assets"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a acme -d "Issue and renew certificates"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a rule -d "Convert, merge, explain, fetch, or watch rule sets"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a control -d "Send NEXUS/1 commands over control socket"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a state -d "Inspect, clear caches, or reset state"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a generate -d "Generate UUIDs, keys, and certificates"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a tools -d "Run network diagnostic tools"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a workspace -d "Compose and synchronize workspace configs"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a convert-config -d "Convert external proxy/URI configs to Nexus KDL"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a provider -d "Inspect, publish or watch subscriptions"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a system-proxy -d "Manage OS system proxy settings"
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a service -d "Manage systemd, launchd, or Windows service"
# @nexus both
complete -c nxd -n "not __fish_seen_subcommand_from $nxd_top" -a version -d "Print Nexus version and build features"

# @nexus runtime
# run & check
complete -c nxd -n "__fish_seen_subcommand_from run check" -s c -l config -r -F -d "KDL configuration file"
complete -c nxd -n "__fish_seen_subcommand_from run check" -s C -l config-dir -r -d "KDL configuration directory"
complete -c nxd -n "__fish_seen_subcommand_from run check" -l host-override -r -F -d "Host override KDL file"
complete -c nxd -n "__fish_seen_subcommand_from run" -l traffic-stats -d "Enable traffic counters"
complete -c nxd -n "__fish_seen_subcommand_from check" -l print-merged -d "Print merged KDL"
complete -c nxd -n "__fish_seen_subcommand_from run check" -l help -d "Show help"

# @nexus tools
complete -c nxd -n "__fish_seen_subcommand_from dashboard; and not __fish_seen_subcommand_from export" -a export -d "Write dashboard assets to a new directory"
complete -c nxd -n "__fish_seen_subcommand_from dashboard; and __fish_seen_subcommand_from export" -a "(__fish_complete_directories)"
complete -c nxd -n "__fish_seen_subcommand_from acme; and not __fish_seen_subcommand_from renew watch" -a renew -d "Check and renew certificates once"
complete -c nxd -n "__fish_seen_subcommand_from acme; and not __fish_seen_subcommand_from renew watch" -a watch -d "Renew certificates continuously"
complete -c nxd -n "__fish_seen_subcommand_from acme; and __fish_seen_subcommand_from renew watch" -s c -l config -r -F -d "KDL configuration file"
complete -c nxd -n "__fish_seen_subcommand_from acme; and __fish_seen_subcommand_from renew watch" -s C -l config-dir -r -a "(__fish_complete_directories)" -d "KDL configuration directory"
complete -c nxd -n "__fish_seen_subcommand_from dashboard acme" -l help -d "Show help"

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

# generate, tools, workspace
complete -c nxd -n "__fish_seen_subcommand_from generate; and not __fish_seen_subcommand_from uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair" -a "uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair"
complete -c nxd -n "__fish_seen_subcommand_from tools; and not __fish_seen_subcommand_from fetch connect stun udp-probe" -a "fetch connect stun udp-probe"
complete -c nxd -n "__fish_seen_subcommand_from workspace; and not __fish_seen_subcommand_from compose refresh-subscription export-share import-share seal-sync open-sync" -a "compose refresh-subscription export-share import-share seal-sync open-sync"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l workspace -r -F -d "Workspace JSON file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l host -r -F -d "Host config JSON file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l out -r -F -d "Output path"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l out-workspace -r -F -d "Output workspace JSON"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l emit-kdl -r -F -d "Emit composed KDL"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l secrets-dir -r -d "Secrets directory"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l format -r -a "auto uri base64 clash sing-box sip008 ovpn" -d "Subscription format"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l subscription-id -r -d "Subscription ID"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l payload -r -F -d "Payload file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l passphrase-file -r -F -d "Passphrase file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l passphrase-env -r -d "Passphrase env var"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l previous-secret -r -F -d "Previous sync passphrase file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l envelope -r -F -d "Sync envelope file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l uri -r -d "Share URI"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l uri-file -r -F -d "Share URI file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l id -r -d "Target ID"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l json-result -d "JSON output"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l raw-kdl -r -F -d "Raw KDL file"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l host-override -d "Apply host override block"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l untrusted -d "Sandbox untrusted raw KDL or share"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l override-dns -d "Override DNS config"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l now-ms -r -d "Timestamp in milliseconds"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l device-label -r -d "Device label for sync envelope"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l active -r -d "Active profile ID"
complete -c nxd -n "__fish_seen_subcommand_from workspace" -l gc-secrets -d "GC unreferenced secrets"

# convert-config, provider, system-proxy, service, version
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l from -r -a "auto uri base64 clash sing-box sip008 ovpn" -d "Source format"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -s o -l output -r -F -d "Output KDL path"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l emit-nodes-json -d "Emit portable nodes JSON"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l secrets-dir -r -d "Secrets directory"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l inline-placeholders -d "Emit inline placeholders"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l ca-file -r -F -d "Fallback CA file"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l inbound-listen -r -d "Generated inbound listen address"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l inbound-type -r -a "mixed socks5 http" -d "Generated inbound type"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l default-group -r -d "Default selector group tag"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l include -r -d "Include node filter regex"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l exclude -r -d "Exclude node filter regex"
complete -c nxd -n "__fish_seen_subcommand_from convert-config" -l tag-prefix -r -d "Prefix added to imported tags"
complete -c nxd -n "__fish_seen_subcommand_from provider; and not __fish_seen_subcommand_from inspect sync watch" -a "inspect sync watch"
complete -c nxd -n "__fish_seen_subcommand_from provider" -s c -l config -r -F -d "KDL configuration file"
complete -c nxd -n "__fish_seen_subcommand_from provider" -s C -l config-dir -r -d "KDL configuration directory"
complete -c nxd -n "__fish_seen_subcommand_from provider" -l host-override -r -F -d "Host overrides"
if test (uname -s) = Linux
    complete -c nxd -n "__fish_seen_subcommand_from provider; and __fish_seen_subcommand_from sync watch" -l reload -d "Request a service reload"
end
complete -c nxd -n "__fish_seen_subcommand_from provider; and __fish_seen_subcommand_from sync" -l print-merged -d "Print expanded KDL"
complete -c nxd -n "__fish_seen_subcommand_from provider" -l offline-cache -d "Allow offline cache"
complete -c nxd -n "__fish_seen_subcommand_from provider; and __fish_seen_subcommand_from sync watch" -s o -l output -r -F -d "Output KDL path"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy; and not __fish_seen_subcommand_from status on off" -a "status on off"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l host -r -d "Proxy host"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l port -r -d "HTTP proxy port"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l http-port -r -d "HTTP proxy port"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l socks-port -r -d "SOCKS proxy port"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l bypass -r -d "Bypass list"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l pac-url -r -d "PAC URL"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l dry-run -d "Preview changes"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l shell-env -d "Emit shell export/unset lines"
complete -c nxd -n "__fish_seen_subcommand_from system-proxy" -l json -d "JSON output"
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
# @nexus both
complete -c nxd -n "__fish_seen_subcommand_from version" -l json -d "JSON output"
