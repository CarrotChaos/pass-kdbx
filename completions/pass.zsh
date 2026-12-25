# Source after compinit.
_pass_kdbx_complete() {
    local first=2
    [[ $words[2] == --db ]] && first=4
    if (( CURRENT == first )); then
        compadd -- init open lock --db
    elif [[ $PREFIX == -* && $words[first] == open ]]; then
        compadd -- --db --timeout --dmenu --rofi
    else
        _files
    fi
}
compdef _pass_kdbx_complete pass
