# pass for Linux

A terminal password manager for KeePass KDBX 4 databases. Run it as `./pass` in the extracted directory to avoid colliding with the Unix password store. Keep a backup and try a disposable vault first. See [VERIFICATION.md](VERIFICATION.md) for test coverage and limitations.

## Getting started

The shell has three commands.

```sh
./pass init                       # Create a new database
./pass open                       # Start the terminal interface
./pass lock                       # Forget this database's cached key
```

If you already have a database, start with `./pass open "/path/to/Work Vault.kdbx"`. The first default is `~/Passwords.kdbx`. All three commands accept a path or a global `--db FILE`. Selection priority is explicit file, `PASS_DB`, then the last database selected by init or open. Each running interface stays on its original database.

`init` refuses to overwrite an existing file. Press Enter on each line to accept its displayed default, then enter and confirm the new master password in the graphical prompt. Ctrl-D at a blank terminal prompt cancels setup.

| Setup prompt | Default | Alternatives |
| --- | --- | --- |
| Key derivation | Argon2d v1.3 | argon2id |
| Memory in MiB | 64 | Positive whole number |
| Iterations | 10 | Positive whole number |
| Parallelism | Up to 4 available logical CPUs | Positive lane count |
| GZip compression | on | off |

New files use KDBX 4.1 and AES-256. To prefill particular answers, supply `--kdf`, `--memory-mib` or `--memory-kib`, `--iterations`, `--parallelism` and `--compression`. Setup only asks for missing settings. Noninteractive end of input takes the remaining defaults. The master password always uses the prompt helper.

## Closing and locking

- **close-without-locking** or Ctrl-D exits the interface. You can reopen the same database without another password prompt until its idle timer expires.
- **lock-vault** or Ctrl-X exits and clears that database's cached key. After leaving the interface, use `./pass lock` or `./pass lock "/path/to/Work Vault.kdbx"`. Locking also ends other active dashboards for that vault when they next check the timer. A running operation or external editor can still finish.
- The default idle timeout is **300 seconds**. Keyboard activity and vault access refresh it. Reopening an unlocked vault reuses its timer setting. Use `./pass open --timeout 900` to change it. The maximum is 604800. With `--timeout 0`, each operation requiring the vault asks again. Use Ctrl-R to reload after a change in that mode.
- A per-vault agent holds password-equivalent data in locked memory. On expiry or lock, it wipes the key, removes its private FIFO under `/dev/shm/pass-kdbx-<uid>/` and exits. There is no persistent database lock file. The directory and selection and timeout files in `~/.pass-kdbx` can remain. Processes running as your user can use the active session. Lock before leaving your desktop.

## Inside the TUI

Choose an action with the arrows or Ctrl-H/J/K/L. Type part of its name to narrow the list, press Tab to complete it or Enter to select it. For example, type `copy-` to see just the clipboard actions. Then pick an entry by title, username or group path. Spaces are literal. Verify the highlighted entry before pressing Enter.

Press **Ctrl-S** on the dashboard to switch between group and title order. The highlighted entry stays selected. In a form, Ctrl-S still saves. Use `/` to find an entry, Ctrl-U to clear the line, Ctrl-R to reload and Esc to go back. Press F1 or `?` for help.

| Action | What it does |
| --- | --- |
| `add-entry` | Choose a group, then enter the title and optional username, URL and notes. Finish notes with a single dot or save with Ctrl-S. Password and optional OTP follow in graphical prompts. |
| `show-entry` | Display the entry, including secrets, on screen. |
| `edit-entry` | Open the entry in your editor. Keep field names and order. |
| `move-entry` | Pick a destination group or type a new group name. |
| `edit-entry-otp` | Set the OTP from a seed alone. A blank answer keeps the existing seed. |
| `delete-entry` | Confirm permanent deletion. |
| `copy-username`, `copy-password` | Copy the chosen login field. |
| `copy-url`, `copy-notes` | Copy the URL or notes. |
| `copy-otp-code` | Generate and copy the current one-time code. |
| `copy-otp-secret` | Copy the long-lived secret used to generate codes. Keep this private. |
| `show-password-qr` | Display the password as a QR code. |
| `generate-password` | Generate and display a random password. Tab shows the available options. |
| `list-groups` | Browse paths, direct entry counts and members, including empty groups. |
| `rename-group` | Pick a group, type a new name and confirm. |
| `move-group-entries` | Move all direct entries from one group to an existing or new path. |
| `delete-group` | Permanently delete the selected group, all nested groups and their entries after confirmation. |
| `edit-kdf-settings` | View or change key derivation and GZip settings for this vault. |
| `change-master-password` | Verify and replace the master password. KDF settings and compression stay unchanged. |
| `help` | Show keyboard controls and the action list. |

Leave the password prompt blank during `add-entry` to review a generated password. Press Enter to accept, N to change length or character groups, or Esc to cancel. The default uses 25 characters with uppercase, lowercase, numbers and symbols. The `add-entry` action takes no arguments.

For a separate password, try `generate-password 32 --no-symbols`. Only this action accepts a length from 1 to 4096 as an argument or with `--length`, plus `--no-upper`, `--no-lower`, `--no-numbers` and `--no-symbols`. Keep at least one group enabled.

A raw TOTP seed becomes a protected `otp` field with a percent-encoded KeePassXC URI. The editor shows this URI. Legacy `TOTP` fields are read and migrated on edit. The code helper receives only the seed and supports SHA1, six digits and 30 seconds.

## Build and desktop integration

The included build is for x86-64 Linux. Rebuild if your system libraries differ. Install a C11 compiler, make, pkg-config and development files for libxml2, OpenSSL, zlib, nettle and wide ncurses. OpenSSL versions before 3.2 also need libargon2. Use a modern glibc system with /proc and tmpfs at /dev/shm.

```sh
make clean && make
# Optional, check for naming conflicts in ~/.local/bin first
make install
```

The build tries `-ltinfow`, then `-ltinfo`, then integrated terminfo. To override, use `make clean && make TINFO_LIBS=-ltinfow`. Change PREFIX to install elsewhere. The optional scripts in completions/ offer shell commands and filenames without opening a database.

- Keep `passprompt`, `passprompt-gtk`, `qr` and `otp` beside the executable. The included helpers require a compatible x86-64 Linux desktop and GTK 3 for prompts. Set `PASS_PROMPT` to a trusted executable that accepts `--message TEXT`, prints one line and returns nonzero on cancellation. The QR and OTP helpers receive a secret in their argument list, visible to processes with permission to inspect it.
- Install wl-clipboard, xclip or xsel for copying. Cleanup runs after 30 seconds and checks for changed content when a matching reader is available. Clipboard managers and terminal recordings can retain secrets.
- Set `EDITOR=nvim` or `EDITOR=vim` for normal configuration with swap, backups, persistent undo, modelines and Viminfo/ShaDa disabled for the edit. Plugins and editor arguments can override protections or record data. Use `PASS_PRIVATE_EDITOR=1 ./pass open` to skip normal Vim/Neovim configuration. Other editors need their own safeguards. The editor must wait for completion. The private tmpfs directory is cleaned up on normal exit. Forced termination can leave files behind and tmpfs can be swapped.

## dmenu and rofi

Run `./passmenu.sh` for dmenu or `./passmenu-rofi.sh` for rofi. Both accept `--db FILE` and use the same unlock session. When upgrading from an earlier build, run `./pass lock` once for any already unlocked vault so the next launch starts its updated session process.

Pick an entry from the sorted 15-row list. Available actions appear in this order.

1. Copy username
2. Copy password
3. Copy TOTP (the current code)
4. Copy URL
5. Copy notes

Missing fields are skipped. After copying, launch either script again within **60 seconds** to go directly to the same entry's actions. Each successful copy restarts this timer.

Press **Esc** in the action menu to return to the entry list, including when you reopened a remembered entry. Press **Esc** in the entry list to exit. Backing out leaves the clipboard and the last successful copy's timer alone.

To change the duration, edit the default `60` near the top of either script. Use `0` to always start with the entry list. You can also override it for a single launch.

```sh
PASSMENU_REMEMBER=90 ./passmenu.sh
PASSMENU_REMEMBER=0 ./passmenu-rofi.sh
```

Only the entry UUID is remembered in the running vault session. No entry data is saved to a separate file. The launchers only receive labels and available actions. Each launch checks the database again. Expiry, locking, disabling password caching or deleting the entry clears or invalidates the shortcut. This timer is independent of the 30-second clipboard cleanup and the vault's idle timeout.

## Groups

New databases start with a single group named `Root`. Existing top-level names such as `Passwords` are preserved.

When you run `add-entry`, press Enter to accept the highlighted group or choose another with the arrows. The default is the group with the most direct entries. Ties go to the first path in the sorted list. If all groups are empty, the top level wins. Type part of a path to filter the list. For a new group, type its path and press Enter when there are no matches, or use Ctrl-N to use the exact path you typed. The group is created when you save the entry.

Use `move-entry` to choose an entry and then a destination. The picker shows the current group. Use the arrows and Enter to choose an existing group. You can also filter the list or create a new path, just as in `add-entry`. For instance, `Work/Email` creates missing groups under the top level. Use `%2F` for a slash within one name and `%25` for a literal percent sign. Press Esc in the picker to cancel.

If the move leaves the old group empty with no subgroups, press Y to remove it. N, Enter or Esc keeps the group. Either choice saves the move. The `edit-entry` command only changes entry fields. Use `edit-entry-otp` to update the OTP seed without opening your editor.

The TUI sorts by group path and then title by default. Press Ctrl-S for one alphabetical list. Both desktop launchers keep their alphabetical lists. Group paths are for display and filtering. Entries still need unique title and username pairs across the database. Duplicate paths are ambiguous for group changes. Use KeePassXC to resolve conflicting names. The configured recycle bin is excluded.

Use the group commands to manage several entries at once.

- `list-groups` shows groups, their direct entry counts and their members.
- `rename-group` asks which group to rename, then asks for a new name. The contents stay together.
- `move-group-entries` asks which group to move entries from, then which group to move them into. The destination picker works like the one for `add-entry`. Review the count and paths, then press Y. The original group and any subgroups stay in place.
- **`delete-group` permanently deletes the entire selected group, including entries in all of its subgroups.** It bypasses the recycle bin. Check the group path and the total counts of entries and subgroups. Press Y to confirm. N, Esc or Enter cancels without changing the file. The top-level group and trees containing the configured recycle bin or entry templates group cannot be deleted. Use `move-entry` or `move-group-entries` first to keep any entries you need.

The TUI shows `Running command...` while it works, including after you confirm a deletion and while the list refreshes. Fast commands may finish almost immediately. Deletion removes the records from the current database. Old backups and unreferenced attachment data can remain.

If an external edit changed the vault, use Ctrl-R and review the refreshed list.

## KDF settings

Run `edit-kdf-settings` inside the TUI. The panel opens with this database's settings. Use Tab or Up/Down to navigate, and Space or Left/Right to choose Argon2d or Argon2id and toggle GZip. Type a number to replace memory in KiB, iterations or parallelism. For example, 65536 KiB is 64 MiB. Changing algorithms loads the new variant's defaults. Choose the variant before entering custom costs.

Press Enter to review and Y to confirm. The graphical prompt verifies the current master password. Esc cancels. Changing the KDF keeps the password. An imported AES-KDF database can retain its existing algorithm or switch to Argon2. Use `change-master-password` to change only the password. This command takes no flags. Shortcuts such as `add`, `edit-otp`, `rekey`, `groups`, `kdf`, `edit`, `show`, `lock` and `close` still work. The old `copy`, `sort` and `path` commands are removed.

## Compatibility and tests

KDBX 4.0 and 4.1 support AES-256 or ChaCha20 outer encryption, Argon2d/id or AES-KDF and Salsa20 or ChaCha20 inner protection. Saves preserve the version, outer cipher, groups, supported custom fields, history and attachment records. Use KeePassXC to manage history, attachments and Auto-Type. KDBX 3, key files, composite keys, Twofish and plugins are outside scope.

Files and expanded payloads are limited to 256 MiB. Argon2 is bounded to 1 GiB, 256 lanes, 10,000 iterations and 16 GiB of memory passes. AES-KDF is limited to one billion rounds. Use one writer at a time. Atomic replacement and changed-file checks cannot coordinate all external writers.

Run `make test` with Python 3, pexpect, pyte and pykeepass. Install keepassxc-cli and nvim to enable the optional integration checks. `FULL_IDLE_TEST=1 make test` adds a real five-minute wait. The suite uses a temporary home and synthetic credentials. Python is only needed for tests.
