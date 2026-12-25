#!/usr/bin/env bash
set -eu
# Seconds to reopen the last entry's actions. Set to 0 to always pick an entry.
export PASSMENU_REMEMBER="${PASSMENU_REMEMBER:-60}"
here=$(dirname -- "$(readlink -f -- "$0")")
mode=--dmenu
if [[ ${1-} == --rofi ]]; then mode=--rofi; shift; fi
exec "$here/pass" open "$mode" "$@"
