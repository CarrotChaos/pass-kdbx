complete -c pass -n 'not __fish_seen_subcommand_from init open lock' -a 'init open lock'
complete -c pass -l db -r -F
complete -c pass -n '__fish_seen_subcommand_from open' -l timeout -x
complete -c pass -n '__fish_seen_subcommand_from open' -l dmenu -l rofi
