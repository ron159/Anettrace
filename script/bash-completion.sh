_anettrace_complete() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    if [ "$prev" = "--trace-profile" ]; then
        COMPREPLY=( $(compgen -W 'oplus ui sched full' -- "$cur") )
        return 0
    fi

    COMPREPLY=( $(compgen -W '-s --saddr -d --daddr --addr -p -D --dport -S --sport -P --port
             --netns --netns-current --pid --uid --min-latency --pkt-len
             --tcp-flags --pkt-len --tcp-rtt --tcp--srtt

             --traffic --interval --basic --diag --diag-quiet --diag-keep --drop --drop-stack
             --sock --monitor --rtt --rtt-detail --filter-srtt
             --filter-minrtt --latency-show --latency-free --latency
             --latency-summary

             -t --trace --force --ret --detail --perfetto-events
             --capture-trace --system-trace-only --ring-buffer --trace-detail --connect-diagnostics
             --trace-profile --perfetto-config --duration --output --date --timestamp --id --mark
             -c --count --hooks
             --tiny-show --trace-stack --trace-matcher --trace-noclone
             --func-stats --rate-limit --btf-path

             -v --debug --verifier-stats --libbpf-debug --bpf-debug -h --help -V --version' -- "$cur") )
}

complete -F _anettrace_complete anettrace
