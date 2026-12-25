_pass_kdbx_complete() {
    local cur=${COMP_WORDS[COMP_CWORD]} first=1
    [[ ${COMP_WORDS[1]-} == --db ]] && first=3
    if (( COMP_CWORD == first )); then
        mapfile -t COMPREPLY < <(compgen -W 'init open lock --db' -- "$cur")
    elif [[ $cur == -* && ${COMP_WORDS[first]-} == open ]]; then
        mapfile -t COMPREPLY < <(compgen -W '--db --timeout --dmenu --rofi' -- "$cur")
    else
        compopt -o filenames
        mapfile -t COMPREPLY < <(compgen -f -- "$cur")
    fi
}
complete -F _pass_kdbx_complete pass
