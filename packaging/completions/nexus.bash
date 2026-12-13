# Bash completion for nexus CLI

_nexus_completions() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local top_cmds="run check rule control state generate tools workspace convert-config provider system-proxy service version -D --directory -V --version --help"
    local rule_cmds="convert merge explain fetch watch --help"
    local control_cmds="status mode connections connection close close-any close-all select probe probe-outbound probe-result group-health user-usage reload clear-cache flush-fakeip dns-query dns-query-result network-change operation events logs diagnostics log-level"
    local state_cmds="inspect clear-cache reset --help"
    local provider_cmds="inspect sync --help"
    local workspace_cmds="compose refresh-subscription export-share import-share seal-sync open-sync --help"
    local generate_cmds="uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair --help"
    local tools_cmds="fetch connect stun udp-probe --help"
    local sysproxy_cmds="status on off --help"
    local service_cmds="install uninstall start stop restart status --help"

    if [[ $COMP_CWORD -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "$top_cmds" -- "$cur") )
        return 0
    fi

    case "${COMP_WORDS[1]}" in
        run)
            if [[ "$prev" == "-c" || "$prev" == "--config" || "$prev" == "--host-override" ]]; then
                COMPREPLY=( $(compgen -f -X '!*.kdl' -- "$cur") )
            elif [[ "$prev" == "-C" || "$prev" == "--config-dir" ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "-c --config -C --config-dir --host-override --traffic-stats --help" -- "$cur") )
            fi
            ;;
        check)
            if [[ "$prev" == "-c" || "$prev" == "--config" || "$prev" == "--host-override" ]]; then
                COMPREPLY=( $(compgen -f -X '!*.kdl' -- "$cur") )
            elif [[ "$prev" == "-C" || "$prev" == "--config-dir" ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "-c --config -C --config-dir --host-override --print-merged --help" -- "$cur") $(compgen -f -X '!*.kdl' -- "$cur") )
            fi
            ;;
        rule)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "$rule_cmds" -- "$cur") )
            elif [[ "$prev" == "--cache-dir" ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                case "${COMP_WORDS[2]}" in
                    fetch|watch)
                        COMPREPLY=( $(compgen -W "--sha256 --cache-dir --ruleset-cache-max-bytes --offline-cache --help" -- "$cur") )
                        ;;
                    convert)
                        COMPREPLY=( $(compgen -W "kdl beve nxmm srs json domain-list ipcidr-list classical adguard --overwrite --lenient --help" -- "$cur") )
                        ;;
                    merge)
                        COMPREPLY=( $(compgen -W "--format --output -o --help" -- "$cur") $(compgen -f -- "$cur") )
                        ;;
                    *)
                        COMPREPLY=( $(compgen -f -- "$cur") )
                        ;;
                esac
            fi
            ;;
        control)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -f -- "$cur") )
            elif [[ $COMP_CWORD -eq 3 ]]; then
                COMPREPLY=( $(compgen -W "--server-uid $control_cmds" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$control_cmds show --auto" -- "$cur") )
            fi
            ;;
        state)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "$state_cmds" -- "$cur") )
            elif [[ "$prev" == "-c" || "$prev" == "--config" ]]; then
                COMPREPLY=( $(compgen -f -X '!*.kdl' -- "$cur") )
            elif [[ "$prev" == "--target" ]]; then
                COMPREPLY=( $(compgen -W "fakeip selectors" -- "$cur") )
            else
                case "${COMP_WORDS[2]}" in
                    inspect)
                        COMPREPLY=( $(compgen -W "-c --config --help" -- "$cur") )
                        ;;
                    clear-cache)
                        COMPREPLY=( $(compgen -W "-c --config --dns --rulesets --help" -- "$cur") )
                        ;;
                    reset)
                        COMPREPLY=( $(compgen -W "-c --config --target --confirm --help" -- "$cur") )
                        ;;
                esac
            fi
            ;;
        generate)
            COMPREPLY=( $(compgen -W "$generate_cmds" -- "$cur") )
            ;;
        tools)
            COMPREPLY=( $(compgen -W "$tools_cmds" -- "$cur") )
            ;;
        workspace)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "$workspace_cmds" -- "$cur") )
            elif [[ "$prev" == "--format" ]]; then
                COMPREPLY=( $(compgen -W "auto uri base64 clash sing-box sip008 ovpn" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--workspace --host --out --secrets-dir --format --help" -- "$cur") $(compgen -f -- "$cur") )
            fi
            ;;
        convert-config)
            if [[ "$prev" == "--from" ]]; then
                COMPREPLY=( $(compgen -W "auto uri base64 clash sing-box sip008 ovpn" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--from --output -o --emit-nodes-json --secrets-dir --inline-placeholders --ca-file --inbound-listen --inbound-type --default-group --include --exclude --tag-prefix --help" -- "$cur") $(compgen -f -- "$cur") )
            fi
            ;;
        provider)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "$provider_cmds" -- "$cur") )
            elif [[ "$prev" == "-c" || "$prev" == "--config" ]]; then
                COMPREPLY=( $(compgen -f -X '!*.kdl' -- "$cur") )
            elif [[ "$prev" == "-C" || "$prev" == "--config-dir" ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "-c --config -C --config-dir --offline-cache -o --output --help" -- "$cur") )
            fi
            ;;
        system-proxy)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "$sysproxy_cmds" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--host --port --http-port --socks-port --bypass --pac-url --dry-run --shell-env --json --help" -- "$cur") )
            fi
            ;;
        service)
            if [[ $COMP_CWORD -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "$service_cmds" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "--config --name --description --binary --workdir --log --user --output-dir --render-target --dry-run --json --help" -- "$cur") )
            fi
            ;;
        version)
            COMPREPLY=( $(compgen -W "--json --help" -- "$cur") )
            ;;
    esac
}

complete -F _nexus_completions nexus
