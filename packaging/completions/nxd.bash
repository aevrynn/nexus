# Bash completion for nxd CLI

_nxd_completions() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local top_cmds=""
    top_cmds+="run check "
    top_cmds+="rule control state generate tools service dashboard "
    local rule_cmds="convert merge explain fetch watch --help"
    local control_cmds="status mode connections connection close close-any close-all select probe probe-outbound probe-batch probe-result group-health user-usage reload clear-cache flush-fakeip dns-query dns-query-result network-change operation events logs diagnostics log-level"
    local state_cmds="inspect clear-cache reset --help"
    local generate_cmds="uuid reality-keypair mldsa65 vless-enc wg-keypair ss2022-key tls-selfsigned ech-keypair --help"
    local tools_cmds="fetch connect --help"
    local service_cmds="install uninstall start stop restart status --help"
    top_cmds+="version -D --directory -V --version --help"

    local cmd_idx=1
    while [[ $cmd_idx -lt $COMP_CWORD ]]; do
        case "${COMP_WORDS[$cmd_idx]}" in
            -D|--directory)
                cmd_idx=$((cmd_idx + 2))
                ;;
            *)
                break
                ;;
        esac
    done

    if [[ $COMP_CWORD -le $cmd_idx ]]; then
        if [[ "$prev" == "-D" || "$prev" == "--directory" ]]; then
            COMPREPLY=( $(compgen -d -- "$cur") )
        else
            COMPREPLY=( $(compgen -W "$top_cmds" -- "$cur") )
        fi
        return 0
    fi

    local sub_idx=$((cmd_idx + 1))
    case "${COMP_WORDS[$cmd_idx]}" in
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
        dashboard)
            if [[ $COMP_CWORD -eq $sub_idx ]]; then
                COMPREPLY=( $(compgen -W "export --help" -- "$cur") )
            elif [[ "$prev" == export ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            fi
            ;;
        rule)
            if [[ $COMP_CWORD -eq $sub_idx ]]; then
                COMPREPLY=( $(compgen -W "$rule_cmds" -- "$cur") )
            elif [[ "$prev" == "--cache-dir" ]]; then
                COMPREPLY=( $(compgen -d -- "$cur") )
            else
                case "${COMP_WORDS[$sub_idx]}" in
                    fetch|watch)
                        COMPREPLY=( $(compgen -W "--sha256 --cache-dir --ruleset-cache-max-bytes --offline-cache --clear-cache --help" -- "$cur") )
                        ;;
                    convert)
                        COMPREPLY=( $(compgen -W "kdl beve nxmm srs json domain-list ipcidr-list classical adguard --overwrite --lenient --help" -- "$cur") )
                        ;;
                    merge)
                        COMPREPLY=( $(compgen -W "--overwrite --lenient --help" -- "$cur") $(compgen -f -- "$cur") )
                        ;;
                    *)
                        COMPREPLY=( $(compgen -f -- "$cur") )
                        ;;
                esac
            fi
            ;;
        control)
            if [[ $COMP_CWORD -eq $sub_idx ]]; then
                COMPREPLY=( $(compgen -f -- "$cur") )
            elif [[ $COMP_CWORD -eq $((sub_idx + 1)) ]]; then
                COMPREPLY=( $(compgen -W "--server-uid $control_cmds" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "$control_cmds show --auto" -- "$cur") )
            fi
            ;;
        state)
            if [[ $COMP_CWORD -eq $sub_idx ]]; then
                COMPREPLY=( $(compgen -W "$state_cmds" -- "$cur") )
            elif [[ "$prev" == "--config" ]]; then
                COMPREPLY=( $(compgen -f -X '!*.kdl' -- "$cur") )
            elif [[ "$prev" == "--target" ]]; then
                COMPREPLY=( $(compgen -W "fakeip selectors" -- "$cur") )
            else
                case "${COMP_WORDS[$sub_idx]}" in
                    inspect)
                        COMPREPLY=( $(compgen -W "--config --help" -- "$cur") )
                        ;;
                    clear-cache)
                        COMPREPLY=( $(compgen -W "--config --dns --rulesets --help" -- "$cur") )
                        ;;
                    reset)
                        COMPREPLY=( $(compgen -W "--config --target --confirm --help" -- "$cur") )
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
        service)
            if [[ $COMP_CWORD -eq $sub_idx ]]; then
                COMPREPLY=( $(compgen -W "$service_cmds" -- "$cur") )
            else
                COMPREPLY=( $(compgen -W "-c --config --name --description --binary --workdir --log --user --output-dir --render-target --dry-run --json --help" -- "$cur") )
            fi
            ;;
        version)
            COMPREPLY=( $(compgen -W "--json --help" -- "$cur") )
            ;;
    esac
}

complete -F _nxd_completions nxd
