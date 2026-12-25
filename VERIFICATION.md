# Verification of the TUI-first build

Tests used disposable vaults and synthetic credentials on x86-64 Linux. The results cover the exercised paths. They do not constitute an independent security audit.

## Interface and storage

- The public commands are init, open and lock. Attempts to run former entry commands, close and the old internal completion option from the shell failed. The test drove the compiled ncurses program in a pseudo-terminal.
- Pressing Enter through all five setup questions produced KDBX 4.1, AES-256, gzip and Argon2d v1.3 with 64 MiB, 10 iterations and up to four available CPUs. PyKeePass also read back custom Argon2id settings with gzip disabled. Invalid values, interactive cancellation and attempts to overwrite an existing database were rejected.
- The TUI tests exercised command, option and entry suggestions, keyboard navigation, resizing, generation choices, cancellation, adding, editing, copying, viewing, QR handoff, rekeying, deletion confirmation, the help screen and Neovim handoff. Cancelling a deletion left the file byte-for-byte unchanged.
- The tests checked the six direct copy actions, empty-field handling, removal of generic copy syntax, and the absence of path, status and sort commands. Ctrl-S toggled sorting on the dashboard and preserved the selected entry. The footer showed the shortcut on wide and narrow terminals. The tests rejected `add-entry` arguments and exercised password settings through the blank-password prompt.
- PyKeePass verified a single top-level group named `Root` on creation. KeePassXC CLI exported the new database to XML, confirming the group name and direct entry placement. A second fixture retained its existing `Passwords` group through editing and rekeying. A nested entry stayed in the same group and a new entry went to the top level.
- Group tests used the `move-entry` picker, created nested paths, checked title and group sorting, renamed a parent and preserved child UUIDs, and used KeePassXC CLI to list the destination of a bulk move. Tests also covered existing names with slashes, rejected name collisions, cancellation and a conflicting external save.
- The `add-entry` picker selected the group with the most direct entries. Tests also selected a different group and created a new path. Moving the last entry exercised both keeping and removing an empty group. The editor test rejected a Group field. The tests checked keyboard completion and help for `add-entry` and `edit-entry-otp`, plus the original `add` and `edit-otp` shortcuts.
- Group deletion tests covered cancellation without file changes, root and reserved subtree protection, and the working message after confirmation. PyKeePass checked that a direct entry, a nested entry and both groups were gone and all four deletion UUIDs were recorded. KeePassXC CLI checked that unrelated entries remained and the deleted ones were absent.
- KDF tests changed both Argon2 variants, memory, iterations, lanes and compression. PyKeePass reopened the files with the original password. Invalid settings, cancellation and a wrong current password left the file unchanged. The tests also checked that `change-master-password` rejected the old flags and preserved the saved settings.
- A test opened a database from the previous release with its active session, edited it in this release and read the change with the previous build. KeePassXC CLI 2.7.10 separately read a password and produced a TOTP from a TUI-created entry. The TUI then read an entry written by KeePassXC.
- An imported KDBX 4.0 fixture used ChaCha20, AES-KDF, Salsa20 inner protection, a nested group, a protected custom field, legacy TOTP, history and an attachment. After editing and rekeying, PyKeePass verified the retained fields and attachment, migrated OTP and unchanged KDF parameters. Wrong passwords and altered ciphertext failed to open.

## Session and launchers

- After close, open succeeded with the password helper deliberately disabled. After external lock, opening with the disabled helper failed. Lock and Ctrl-X ended the selected session. A second database retained its own session. Timeout zero left no cache pipe.
- A two-second timeout exercised keyboard renewal, automatic shutdown, removal of the session pipe and cancellation of an in-progress generation confirmation. A separate full-length timing run on the revised session code saw the FIFO disappear 300.04 seconds after close. Opening again with the password helper disabled failed. Use FULL_IDLE_TEST=1 to include a five-minute check.
- The actual launcher scripts ran against dmenu and rofi substitutes that checked their arguments, sorted list, visible actions and copied data. Both showed only available copy actions, in the same order on first selection and on reopening a remembered entry. The tests switched entries and launchers, disabled remembering, changed the duration, locked the vault, and replaced an entry under the same name. Cloned databases with identical UUIDs retained separate selections.
- For both launcher scripts, the test simulated Escape by returning the menu cancellation status. It checked that Escape from fresh and remembered action menus returned to the entry list, that selecting a different account copied its username, and that Escape from the entry list exited without changing the clipboard.
- A real-time run used the default 60 seconds. A launch after 58.1 seconds resumed the actions, cancellation preserved the original deadline, and a launch after 60.7 seconds opened the full picker. The graphical prompt, clipboard and QR/OTP handoffs used test programs. A real desktop and clipboard history were outside this test.

## Build and limitations

The full suite passed with GCC 14.2 and GCC 16.2 using warnings as errors. It also passed with the libargon2 fallback and under AddressSanitizer and UndefinedBehaviorSanitizer with leak detection disabled. Run make test as described in README.md.

The supplied binary helpers were retained. A direct QR smoke test succeeded. In this environment the bundled otp executable exited with `restrict_process: Invalid argument`. A test helper verified that the application passed the extracted seed, but the bundled executable still needs a compatible host. No process restrictions were disabled.

A process running as the same user can use an unlocked session. The external helpers, configured editor and plugins, terminal and clipboard can expose data. Keep backups and avoid concurrent writes. See README.md for details.
