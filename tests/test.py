"""Drive the real ncurses interface in a PTY. No real credentials or display."""
import os
import base64
import io
import hashlib
from lxml.etree import SubElement
from pykeepass import PyKeePass
from pykeepass.kdbx_parsing.kdbx4 import kdf_uuids
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time

import pexpect
import pyte

src = Path(__file__).resolve().parents[1]
temp = tempfile.TemporaryDirectory(prefix="ui-check-")
home = Path(temp.name)
cli = home / "pass"
shutil.copy2(src / "pass", cli)
env = {**os.environ, "HOME": str(home), "PASS_PROMPT": str(home / "ask"),
       "EDITOR": str(home / "editor"), "TERM": "xterm-256color", "LANG": "C.UTF-8",
       "PATH": str(home) + ":/usr/bin:/bin", "WAYLAND_DISPLAY": "test-only"}
for var in ("PASSMENU_REMEMBER", "TEST_OTP", "MASTER", "NEW", "PASS_PRIVATE_EDITOR", "XDG_CACHE_HOME", "NO_COLOR", "TEST_PASSWORD", "PASS_DB", "VIMRUNTIME", "XDG_CONFIG_HOME", "XDG_STATE_HOME",
            "NVIM_APPNAME", "VIMINIT", "EXINIT", "XDG_DATA_HOME", "LC_ALL"):
    env.pop(var, None)


def script(name, data):
    path = home / name
    path.write_text("#!/bin/sh\nset -eu\n" + data + "\n")
    path.chmod(0o700)


script("ask", '''
echo "$2" >> "$HOME/prompt-log"
case "$2" in
    "Password"*) echo "${TEST_PASSWORD-dummy-value}";;
    "OTP"*) echo "${TEST_OTP-JBSWY3DPEHPK3PXP}";;
    "New master"*|"Confirm new"*) echo "${NEW-example-master}";;
    *) echo "${MASTER-example-master}";;
esac
''')
script("otp", 'test "$1" = JBSWY3DPEHPK3PXP; echo 123456')
script("editor", '''test -t 0 && test -t 1 || exit 1
if grep -q "^Group:" "$1"; then exit 1; fi
sed -i 's/^Title: .*/Title: Updated/' "$1"
''')
script("wl-copy", 'cat > "$HOME/clipboard"')
script("wl-paste", 'cat "$HOME/clipboard"')


def run(*args, data="", **changes):
    return subprocess.run([cli, *args], input=data, capture_output=True, text=True,
                          check=True, timeout=15, env={**env, **changes}).stdout.strip()


class Terminal:
    def __init__(self, *args, **changes):
        self.screen = pyte.Screen(88, 24)
        self.stream = pyte.Stream(self.screen)
        self.proc = pexpect.spawn(str(cli), list(args), env={**env, **changes},
                                  encoding="utf-8", codec_errors="replace", dimensions=(24, 88))
        self.proc.delaybeforesend = .02

    def send(self, data):
        self.proc.send(data)

    def wait(self, target, limit=6):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            try:
                self.stream.feed(self.proc.read_nonblocking(8192, .1))
            except pexpect.TIMEOUT:
                pass
            except pexpect.EOF:
                break
            frame = "\n".join(self.screen.display)
            if target in frame:
                if os.environ.get("TRACE_TUI"):
                    print("frame", target, frame, sep="\n")
                return frame
        raise AssertionError(f"Expected {target!r}\n" + "\n".join(self.screen.display))

    def finish(self, keys=""):
        if keys:
            self.send(keys)
        self.proc.expect(pexpect.EOF, timeout=8)
        self.stream.feed(self.proc.before)
        self.proc.close()
        assert self.proc.exitstatus == 0, (self.proc.exitstatus, self.proc.signalstatus)


menu_stub = r'''
if test "$(basename "$0")" = rofi; then
  test "$1 $2 $3 $4 $5 $6" = "-dmenu -i -no-custom -no-sort -disable-history -l"
  shift 6
else
  test "$1 $2" = "-i -l"
  shift 2
fi
test "$2" = -p
echo "$3" >> "$HOME/trace"
case "$3" in
  Entry)
    test "$1" = 15
    cat > "$HOME/list"
    ;;
  Action)
    cat > "$HOME/actions"
    test "$1" = "$(wc -l < "$HOME/actions")";;
  *) exit 1;;
esac
# Each line is one selection. An empty line simulates Escape.
reply=$(printf '%s\n' "$REPLIES" | sed -n "$(wc -l < "$HOME/trace")p")
test -n "$reply" || exit 1
printf '%s\n' "$reply"
'''
script("dmenu", menu_stub)
script("rofi", menu_stub)
script("qr", 'printf "%s" "$1"')
def header(vault):
    return vault.kdbx.header.value.dynamic_header


def params(vault):
    return {k: v.value for k, v in header(vault).kdf_parameters.data.dict.items()
            if k != "S" and not k.startswith("_")}



db = home / "Passwords.kdbx"
other = home / "Second vault.kdbx"
external = home / "External.kdbx"
clip = home / "clipboard"
env["OTP"] = "JBSWY3DPEHPK3PXP"


def pipe_for(path):
    return Path(f"/dev/shm/pass-kdbx-{os.geteuid()}") / hashlib.sha256(bytes(path.resolve())).hexdigest()


pipe = pipe_for(db)


def read(path=db, password="example-master"):
    return PyKeePass(path, password=password)


def entry(title):
    return read().find_entries(title=title, first=True)


def fixture():
    for word in "add add-entry edit edit-otp edit-entry-otp move-entry show copy delete otp qr generate gen rekey kdf groups list-groups change-master-password delete-group rename-group move-group sort path status close menu --internal-complete".split():
        p = subprocess.run([cli, word], input="", capture_output=True, text=True, env=env, timeout=5)
        assert p.returncode > 0, word
    ui = Terminal("init")
    for prompt in ("[argon2d]", "[64]", "[10]", "Parallelism", "[on]"):
        ui.wait(prompt)
        ui.send("\r")
    ui.finish()
    assert db.stat().st_mode & 0o777 == 0o600
    assert pipe.is_fifo() and pipe.stat().st_mode & 0o777 == 0o600
    assert pipe.parent.stat().st_mode & 0o777 == 0o700
    v = read()
    assert (v.version, v.encryption_algorithm) == ((4, 1), "aes256")
    assert v.root_group.name == "Root" and not v.root_group.subgroups
    assert params(v) == {"$UUID": kdf_uuids["argon2"], "I": 10, "M": 65536 * 1024,
                         "P": min(4, len(os.sched_getaffinity(0))), "V": 19}
    assert header(v).compression_flags.data.compression

    run("lock")
    assert not pipe.exists()
    db.rename(other)
    run("init", str(db), data="argon2id\n1\n1\n1\noff\n")
    v = read()
    assert not header(v).compression_flags.data.compression
    assert params(v) == {"$UUID": kdf_uuids["argon2id"], "I": 1, "M": 1048576, "P": 1, "V": 19}
    for value in ("bad\n", "argon2id\n0\n", "\n\n-1\n", "\n\n\n257\n", "\n\n\n\nmaybe\n"):
        p = subprocess.run([cli, "init", external], input=value, capture_output=True, text=True, env=env)
        assert p.returncode > 0 and not external.exists()
    ui = Terminal("init", str(external))
    ui.wait("[argon2d]")
    ui.send("\x04")
    ui.proc.expect(pexpect.EOF, timeout=5)
    ui.proc.close()
    assert ui.proc.exitstatus > 0 and not external.exists()
    before = db.read_bytes()
    result = subprocess.run([cli, "init", db], input="", text=True, capture_output=True, env=env)
    assert result.returncode > 0 and db.read_bytes() == before
    print("Three shell commands, setup defaults, overrides, cancellation and invalid settings passed")
    for name, user in (("Private", ""), ("Work Mail", "alice"), ("Accounts", "bob")):
        ui = Terminal("open", TEST_OTP="" if not user else env["OTP"])
        ui.wait("COMMANDS")
        ui.send("add-entry\r")
        ui.wait("SELECT GROUP FOR NEW ENTRY")
        ui.send("\r")
        ui.wait("ADD ENTRY")
        ui.send(name + "\r" + user + "\x13")
        ui.wait("Entry added.")
        ui.finish("close\r")
    assert pipe.is_fifo()
    ui = Terminal("open", PASS_PROMPT="/bin/false")
    ui.wait("Work Mail/alice")
    ui.finish("close\r")
    vault = read()
    assert vault.root_group.name == "Root"
    assert {e.title for e in vault.root_group.entries} == {"Private", "Work Mail", "Accounts"}
    assert entry("Work Mail").otp.startswith("otpauth://totp/Work%20Mail:alice?secret=")
    print("Add, automatic URI and close/reopen without a prompt passed")


def menus():
    dm, rofi = "passmenu.sh", "passmenu-rofi.sh"
    for name in (dm, rofi):
        shutil.copy2(src / name, home / name)
    trace = home / "trace"
    full = ["Copy username", "Copy password", "Copy TOTP"]

    def launch(name, action, result, prompts, actions, chosen="Accounts/bob", path=db, **changes):
        trace.write_text("")
        clip.write_text("untouched")
        args = [home / name, "--db", path]
        replies = action if isinstance(action, list) else ([chosen] if prompts.startswith("Entry") else []) + [action]
        assert len(replies) == len(prompts.split())
        subprocess.run(args, check=True, timeout=15, capture_output=True,
                       env={**env, "PASS_PROMPT": "/bin/false", "REPLIES": "\n".join(replies), **changes})
        assert trace.read_text().split() == prompts.split(), (name, action, trace.read_text())
        if "Action" in prompts:
            assert (home / "actions").read_text().splitlines() == actions
        assert clip.read_text() == result
        if "Entry" in prompts and path == db:
            assert (home / "list").read_text().splitlines() == ["Accounts/bob", "Private", "Work Mail/alice"]

    for name in (dm, rofi):
        launch(name, [""], "untouched", "Entry", [])
        launch(name, ["Accounts/bob", "", ""], "untouched", "Entry Action Entry", full)
        launch(name, ["Private", "", "Accounts/bob", "Copy username"], "bob",
               "Entry Action Entry Action", full)
        launch(name, ["", ""], "untouched", "Action Entry", full)
        launch(name, "Copy password", "dummy-value", "Action", full)
        launch(name, ["", "Work Mail/alice", "Copy username"], "alice", "Action Entry Action", full)
        launch(name, "Copy username", "alice", "Action", full)
        launch(name, "Copy TOTP", "123456", "Action", full)
        launch(name, ["", "Private", "Copy password"], "dummy-value",
               "Action Entry Action", ["Copy password"])
        launch(name, "Copy password", "dummy-value", "Action", ["Copy password"])
        launch(name, "Copy username", "bob", "Entry Action", full, PASSMENU_REMEMBER="0")
        # Changing the default in the script itself also works.
        script_path = home / name
        original = script_path.read_text()
        script_path.write_text(original.replace("PASSMENU_REMEMBER:-60", "PASSMENU_REMEMBER:-0"))
        launch(name, "Copy password", "dummy-value", "Entry Action", full)
        launch(name, "Copy username", "bob", "Entry Action", full)
        script_path.write_text(original)
    launch(dm, "Copy username", "bob", "Entry Action", full)
    launch(rofi, "Copy password", "dummy-value", "Action", full)
    clone = home / "Clone.kdbx"
    shutil.copyfile(db, clone)
    try:
        launch(dm, "Copy username", "alice", "Entry Action", full, "Work Mail/alice", clone,
               PASS_PROMPT=str(home / "ask"))
        launch(dm, "Copy username", "bob", "Action", full)
        launch(rofi, "Copy username", "alice", "Action", full, path=clone)
        # Delete and recreate under the same visible name with a different UUID.
        vault = read(clone)
        vault.delete_entry(vault.find_entries(title="Work Mail", first=True))
        vault.add_entry(vault.root_group, "Work Mail", "alice", "new")
        vault.save()
        launch(rofi, "Copy password", "new", "Entry Action", full[:2], "Work Mail/alice", clone)
    finally:
        run("lock", str(clone))
    run("lock", str(db))
    launch(rofi, "Copy username", "bob", "Entry Action", full, PASS_PROMPT=str(home / "ask"),
           PASSMENU_REMEMBER="1")
    launch(dm, ["", ""], "untouched", "Action Entry", full)
    time.sleep(1.15)
    launch(rofi, "Copy username", "alice", "Entry Action", full, "Work Mail/alice")
    print("Menu order, filtering, Escape navigation, resume, switch, vault isolation, UUID replacement, lock and expiry passed")


def group_checks():
    path = home / "Grouped vault.kdbx"
    v = read()
    nested = v.add_group(v.add_group(v.root_group, "Local"), "Personal")
    kept = v.add_entry(nested, "Nested", "child", "original")
    literal = v.add_group(v.root_group, "A/B")
    v.add_entry(literal, "Escaped", "name", "untouched")
    templates = v.add_group(v.add_group(v.root_group, "Special"), "Templates")
    SubElement(v.tree.find("Meta"), "EntryTemplatesGroup").text = base64.b64encode(templates.uuid.bytes).decode()
    v.save(path)
    try:
        ui = Terminal("open", str(path))
        ui.wait("BY GROUP")

        def move(account, expected, target, answer=None):
            ui.send("move-entry " + account + "\r")
            frame = ui.wait("SELECT GROUP TO MOVE ENTRY INTO")
            assert account in frame and "[" + expected + "]" in frame
            ui.send(target + "\r")
            if answer is not None:
                assert expected in ui.wait("Delete the empty group?")
                ui.send(answer)
            ui.wait("Entry moved.")

        before = path.read_bytes()
        ui.send("move-entry Escaped/name\r")
        ui.wait("SELECT GROUP TO MOVE ENTRY INTO")
        ui.send("\x1b")
        ui.wait("COMMANDS")
        assert path.read_bytes() == before
        move("Accounts/bob", "Root", "Work Team/Email")
        move("Work Mail/alice", "Root", "Root/Work Team/Email")
        move("Private", "Root", "Root/Work Team")
        vault = read(path)
        team = vault.find_groups(name="Work Team", first=True)
        mail = team.subgroups[0]
        assert len(mail.entries) == 2 and mail.name == "Email"
        assert len(team.entries) == 1 and team.entries[0].title == "Private"
        assert vault.find_entries(title="Escaped", first=True).group.uuid == literal.uuid
        ui.send("list-groups\r")
        ui.wait("Root/Work Team/Email  (2)")
        ui.send("\r")
        ui.wait("COMMANDS")
        ui.send("\x13")
        frame = ui.wait("Sorted by title.")
        assert frame.index("Accounts/bob") < frame.index("Private")
        ui.send("\x13")
        frame = ui.wait("Sorted by group.")
        assert frame.index("Private") < frame.index("Accounts/bob")
        ui.send("copy-username ")
        ui.wait("ENTRIES   1 /")
        ui.send("\x13")
        ui.wait("Sorted by title.")
        ui.send("\t")
        ui.wait("copy-username Escaped/name")
        ui.send("\x15\x13")
        ui.wait("Sorted by group.")
        ui.send("rename-group\r")
        ui.wait("SELECT GROUP TO RENAME")
        ui.send("Work Team\r")
        ui.wait("ENTER A NEW GROUP NAME")
        ui.send("Office\r")
        ui.wait("Save this change?")
        ui.send("y")
        ui.wait("Group renamed.")
        vault = read(path)
        assert vault.find_groups(name="Office", first=True).uuid == team.uuid
        assert vault.find_groups(name="Email", first=True).uuid == mail.uuid
        before = path.read_bytes()
        ui.send("rename-group\rOffice\rLocal\ry")
        ui.wait("already exists")
        assert before == path.read_bytes()
        ui.send("move-group\r")
        ui.wait("SELECT GROUP TO MOVE ENTRIES FROM")
        ui.send("Office\r")
        ui.wait("SELECT GROUP TO MOVE ENTRIES INTO")
        ui.send("Archive\r")
        ui.wait("Move 1 direct entry")
        ui.send("n")
        ui.wait("COMMANDS")
        assert before == path.read_bytes()
        ui.send("move-group-entries\rOffice\rArchive\ry")
        ui.wait("Entries moved.")
        vault = read(path)
        assert vault.find_entries(title="Private", first=True).group.name == "Archive"
        assert vault.find_groups(name="Email", first=True).uuid == mail.uuid
        assert len(vault.find_groups(name="Email", first=True).entries) == 2
        ui.send("move-group\rEmail\rRoot/Archive\r")
        ui.wait("Move 2 direct entries")
        ui.send("y")
        ui.wait("Entries moved.")
        vault = read(path)
        archive = vault.find_groups(name="Archive", first=True)
        assert {e.title for e in archive.entries} == {"Accounts", "Work Mail", "Private"}
        assert not vault.find_groups(name="Email", first=True).entries
        assert vault.find_entries(title="Nested", first=True).uuid == kept.uuid
        assert vault.find_entries(title="Accounts", first=True).otp == entry("Accounts").otp
        xc = shutil.which("keepassxc-cli")
        if xc:
            listing = subprocess.run([xc, "ls", "-q", path, "Archive"], input="example-master\n",
                                     env=env, check=True, capture_output=True, text=True, timeout=20)
            assert set(listing.stdout.splitlines()) == {"Accounts", "Work Mail", "Private"}
        move("Private", "Root/Archive", "Root")
        assert read(path).find_entries(title="Private", first=True).group.is_root_group
        def add(title, group=""):
            ui.send("add-entry\r")
            ui.wait("SELECT GROUP FOR NEW ENTRY")
            ui.send(group + "\r")
            ui.wait("ADD ENTRY")
            ui.send(title + "\x13")
            ui.wait("Entry added.")

        add("AutoGroup")
        assert read(path).find_entries(title="AutoGroup", first=True).group.uuid == archive.uuid
        move("AutoGroup", "Root/Archive", "Spare")
        move("AutoGroup", "Root/Spare", "Other", "n")
        vault = read(path)
        assert not vault.find_groups(name="Spare", first=True).entries
        assert vault.find_entries(title="AutoGroup", first=True).group.name == "Other"
        move("AutoGroup", "Root/Other", "Root", "y")
        vault = read(path)
        assert not vault.find_groups(name="Other")
        assert vault.find_entries(title="AutoGroup", first=True).group.is_root_group
        before = path.read_bytes()
        ui.send("delete-group\r")
        ui.wait("SELECT GROUP TO DELETE")
        ui.send("Spare\r")
        ui.wait("Delete this group and all contents?")
        ui.send("n")
        ui.wait("Group deletion cancelled.")
        assert path.read_bytes() == before
        ui.send("delete-group\rRoot\r")
        ui.wait("top-level group cannot be deleted")
        assert path.read_bytes() == before
        ui.send("delete-group\rSpecial\r")
        ui.wait("reserved group")
        assert path.read_bytes() == before
        ui.send("delete-group\rSpare\ry")
        ui.wait("Group deleted.")
        assert not read(path).find_groups(name="Spare")
        add("LocalAccount", "Local")
        move("LocalAccount", "Root/Local", "")  # Accept the highlighted top level.
        ui.send("move-entry LocalAccount\r")
        ui.wait("SELECT GROUP TO MOVE ENTRY INTO")
        ui.send("Loc\x0e")  # New group despite the partial match with Local.
        ui.wait("Entry moved.")
        move("LocalAccount", "Root/Loc", "Local", "y")
        vault = read(path)
        removed = [vault.find_groups(name="Local", first=True), nested, kept,
                   vault.find_entries(title="LocalAccount", first=True)]
        before = path.read_bytes()
        ui.send("delete-group\rLocal\r")
        ui.wait("Permanently delete 2 entries and 1 subgroup")
        ui.send("\x1b")
        ui.wait("Group deletion cancelled.")
        assert path.read_bytes() == before
        ui.send("delete-group\rLocal\r")
        ui.wait("Delete this group and all contents?")
        progress = io.StringIO()
        ui.proc.logfile_read = progress
        ui.send("y")
        ui.wait("Group deleted.")
        ui.proc.logfile_read = None
        assert "Running command..." in progress.getvalue()
        vault = read(path)
        assert not vault.find_groups(name="Local") and not vault.find_groups(name="Personal")
        assert not vault.find_entries(title="LocalAccount") and not vault.find_entries(title="Nested")
        assert vault.find_entries(title="Escaped", first=True).group.uuid == literal.uuid
        deleted = {base64.b64decode(n.text) for n in vault.tree.findall("Root/DeletedObjects/DeletedObject/UUID")}
        assert all(obj.uuid.bytes in deleted for obj in removed)
        if xc:
            listing = subprocess.run([xc, "ls", "-q", "-R", path], input="example-master\n",
                                     env=env, check=True, capture_output=True, text=True, timeout=20)
            assert "Nested" not in listing.stdout and "LocalAccount" not in listing.stdout
            assert "Escaped" in listing.stdout
        add("NewAccount", "New Folder")
        assert read(path).find_entries(title="NewAccount", first=True).group.name == "New Folder"
        ui.send("move-group\rArchive\rRoot\r")
        ui.wait("Move 2 direct entries")
        fresh = read(path)
        fresh.add_entry(fresh.root_group, "External update", "user", "test")
        fresh.save()
        before = path.read_bytes()
        ui.send("y")
        ui.wait("database changed")
        assert path.read_bytes() == before
        ui.finish("lock\r")
        # A cached session permits opening the panel but saving needs the right master password.
        ui = Terminal("open", str(path))
        ui.wait("COMMANDS")
        ui.finish("close\r")
        ui = Terminal("open", str(path), MASTER="incorrect")
        ui.wait("COMMANDS")
        ui.send("edit-kdf-settings\r")
        ui.wait("KDF SETTINGS")
        ui.send("\t4096\ry")
        ui.wait("wrong password")
        assert path.read_bytes() == before
        ui.finish("lock\r")
        print("Group selection, sorting, rename, bulk moves, cleanup, deletion, cancellation and stale vault checks passed")
    finally:
        run("lock", str(path))


def check():
    fixture()
    menus()
    group_checks()
    ui = Terminal("open", str(db), TEST_PASSWORD="dummy-value")
    frame = ui.wait("^D close")  # Wait for the footer before inspecting both columns.
    assert "COMMANDS" in frame and "dummy-value" not in frame and "copy-username" in frame and "Ctrl-S sort" in frame
    for y, x, color in [(0, 2, "cyan"), (0, 11, "blue"), (0, 72, "blue"),
                        (6, 5, "default"), (23, 2, "blue")]:
        cell = ui.screen.buffer[y][x]
        assert cell.fg == color and cell.bg == "default" and cell.reverse and not cell.bold, cell
    print("Cyan badge and blue bars use terminal background for lettering")
    assert frame.index("Accounts/bob") < frame.index("Work Mail/alice")
    assert "add-entry" in frame and "edit-entry-otp" in frame and "edit-otp" not in frame and "generate-password" in frame and "--" not in frame
    ui.send("\x0a\x0c")
    ui.wait("> edit-entry ")
    ui.send("\x08")
    ui.wait("Open an entry")
    ui.send("edit\x0a\t")
    ui.wait("> edit-entry-otp ")
    ui.send("bob\r")
    ui.wait("OTP prompt finished.")
    ui.send("show-entry bob\r")
    ui.wait("otpauth://totp/Accounts:bob?secret=")
    ui.send("\r")
    ui.wait("COMMANDS")
    ui.send("edit-otp bob\r")
    ui.wait("OTP prompt finished.")
    ui.send("edit \x0a\x0b\t")
    ui.wait("edit-entry Accounts/bob")
    ui.send("\x15edi\x08\x0ct bob")
    ui.wait("> edit bob")
    ui.send("\x15edt alice\x01\x0c\x0ci")
    ui.wait("> edit alice")
    ui.send("\x15")
    ui.wait("Type a command")
    print("Ctrl-H/J/K/L, edit-entry-otp and visible URI passed")
    ui.send("edit \x1b[B\t")
    ui.wait("edit-entry Private")
    ui.send("\x15")
    ui.wait("Type a command")
    ui.send("ed")
    ui.wait("Open an entry")
    ui.send("\talic")
    assert "Accounts/bob" not in ui.wait("edit-entry alic")
    ui.send("\t")
    ui.wait("edit-entry Work Mail/alice")
    ui.send("\r")
    ui.wait("Updated/alice")
    assert entry("Updated").username == "alice"
    print("Command and entry completion, editor handoff and refresh passed")
    ui.send("copy-")
    copies = ui.wait("copy-otp-secret")
    assert all("copy-" + name in copies for name in ("username", "password", "url", "otp-code", "notes"))
    assert "copy --" not in copies
    ui.send("us\tbob\r")
    ui.wait("Copied.")
    assert (home / "clipboard").read_text() == "bob"
    ui.send("copy-username Private\r")
    ui.wait("requested field is empty")
    assert clip.read_text() == "bob"
    ui.send("copy-password bob\r")
    ui.wait("Copied.")
    assert clip.read_text() == "dummy-value"
    ui.send("copy-otp-secret bob\r")
    ui.wait("Copied.")
    assert clip.read_text() == env["OTP"]
    ui.send("show-password-qr alice\r")
    ui.wait("PASSWORD QR")
    ui.wait("dummy-value")
    ui.send("\r")
    ui.wait("COMMANDS")
    ui.send("copy-otp-code alice\r")
    ui.wait("Copied.")
    assert (home / "clipboard").read_text() == "123456"
    ui.send("show-entry bob\r")
    ui.wait("dummy-value")
    ui.send("\r")
    assert "dummy-value" not in ui.wait("COMMANDS")
    ui.send("ad\t")
    ui.wait("> add-entry")
    ui.send("\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("New Service\rjane\rhttps://example.org\rline one\rline two\r.\r")
    ui.wait("New Service/jane")
    assert "line one\nline two" == entry("New Service").notes
    original = db.read_bytes()
    ui.send("copy-url jane\r")
    ui.wait("Copied.")
    assert clip.read_text() == "https://example.org"
    ui.send("copy-notes jane\r")
    ui.wait("Copied.")
    assert clip.read_text() == "line one\nline two"
    ui.send("delete-entry jane\r")
    ui.wait("Permanently delete")
    ui.send("n")
    ui.wait("Deletion cancelled")
    assert entry("New Service") and original == db.read_bytes()
    ui.send("delete jane\ry")
    ui.wait("Entry deleted")
    assert entry("New Service") is None
    print("Clipboard, OTP, reveal, add and delete passed")
    for removed in ("path", "sort", "status", "copy --password bob", "copy bob"):
        ui.send(removed)
        ui.wait("No matching command")
        ui.send("\x15")
        ui.wait("Type a command")
    ui.send("help\r")
    frame = ui.wait("edit-entry-otp")
    assert "Ctrl-S toggles" in frame and "add-entry" in frame
    ui.send("\r")
    ui.wait("COMMANDS")
    original = db.read_bytes()
    ui.send("change-master-password --kdf argon2d\r")
    ui.wait("takes no arguments")
    prompt_log = home / "prompt-log"
    prompt_log.write_text("")
    assert original == db.read_bytes()
    ui.send("edit-kdf-settings\r")
    ui.wait("KDF SETTINGS")
    ui.wait("Argon2id")
    ui.send(" ")
    ui.wait("65536")
    ui.send("\t1\r")
    ui.wait("unsupported Argon2 cost")
    ui.send("\x1b")
    ui.wait("COMMANDS")
    assert original == db.read_bytes()
    ui.send("edit-kdf-settings\r")
    ui.wait("KDF SETTINGS")
    ui.send(" \t2048\t2\t2\t \r")
    ui.wait("Apply these settings?")
    ui.send("n")
    ui.wait("COMMANDS")
    assert original == db.read_bytes()
    ui.send("edit-kdf-settings\r")
    ui.wait("KDF SETTINGS")
    ui.send(" \t2048\t2\t2\t \r")
    ui.wait("Apply these settings?")
    ui.send("y")
    ui.wait("KDF settings saved.")
    v = read()
    assert params(v) == {"$UUID": kdf_uuids["argon2"], "I": 2, "M": 2097152, "P": 2, "V": 19}
    assert header(v).compression_flags.data.compression
    ui.send("edit-kdf-settings\r")
    ui.wait("KDF SETTINGS")
    ui.send(" \t1024\t1\t1\t \ry")
    ui.wait("KDF settings saved.")
    configured = read()
    assert params(configured)["$UUID"] == kdf_uuids["argon2id"]
    assert prompt_log.read_text().splitlines() == ["Master password"] * 2
    ui.send("change-master-password\r")
    ui.wait("Master password changed.")
    assert params(read()) == params(configured)
    assert prompt_log.read_text().splitlines()[-3:] == ["Master password", "New master password", "Confirm new master password"]
    assert not header(read()).compression_flags.data.compression
    print("KDF settings, validation, cancellation and password-only rekey passed")
    ui.send("generate-password ")
    ui.wait("--no-symbols")
    ui.send("30 --no-up\t\r")
    ui.wait("GENERATED PASSWORD")
    ui.send("\r")
    ui.wait("COMMANDS")
    ui.screen.resize(16, 52)
    ui.proc.setwinsize(16, 52)
    ui.send("edit bob")
    assert "Ctrl-S sort" in ui.wait("edit bob")
    ui.wait("Accounts/bob")
    ui.send("\x15")
    ui.wait("COMMANDS")
    ui.finish("close-without-locking\r")
    assert pipe.exists()
    print("Rekey, generation, resize and quit passed")
    ui = Terminal("open", PASS_PROMPT="/bin/false", NO_COLOR="1")
    ui.wait("COMMANDS")
    ui.finish("quit\r")
    print("Quit and reopen without a master prompt passed")
    ui = Terminal("open", TEST_PASSWORD="")
    ui.wait("COMMANDS")
    for parameter in ("--length 30", "--no-lower", "20"):
        ui.send("add-entry " + parameter + "\r")
        ui.wait("takes no arguments")
    ui.send("add")
    frame = ui.wait("> add")
    assert "--length" not in frame and "--no-lower" not in frame
    ui.send("\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("Generated\ranna\x13")
    first = ui.wait("Is that OK?")
    assert "25 characters" in first and "symbols" in first
    ui.send("n")
    ui.wait("[x] Symbols")
    ui.send("9999\r")
    ui.wait("Length must be 1 to 4096")
    ui.send("32\x0a \x0a \x0a\x0a \x0b ")
    ui.wait("Keep at least one character group")
    ui.send("\r")
    ui.wait("32 characters long and use numbers.")
    ui.send("n")
    ui.wait("PASSWORD SETTINGS")
    ui.send("18\x1b")
    ui.wait("32 characters long and use numbers.")
    ui.send("y")
    ui.wait("Generated/anna")
    saved = entry("Generated").password
    assert len(saved) == 32 and saved.isdigit()
    ui.send("add-entry\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("Alphanumeric\x13")
    initial = ui.wait("Is that OK?")
    assert "25 characters" in initial and "symbols" in initial
    ui.send("n")
    ui.wait("[x] Symbols")
    ui.send("\x0b \r")
    assert "symbols" not in ui.wait("Is that OK?")
    ui.send("\r")
    ui.wait("Entry added.")
    saved = entry("Alphanumeric").password
    assert len(saved) == 25 and saved.isalnum()
    ui.send("add-entry\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("Declined\x13")
    ui.wait("Is that OK?")
    ui.send("\x1b")
    ui.wait("Add cancelled.")
    assert entry("Declined") is None
    ui.send("add-entry\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("Default\x13")
    ui.wait("Is that OK?")
    ui.send("Y")
    ui.wait("Entry added.")
    saved = entry("Default").password
    assert len(saved) == 25 and not saved.isalnum()
    ui.finish("quit\r")
    print("Blank password, confirmation, changes, cancel and defaults passed")
    vault = db
    before = vault.read_bytes()
    ui = Terminal("open", "--timeout", "2", TEST_PASSWORD="")
    ui.wait("COMMANDS")
    ui.send("add-entry\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("Expired\x13")
    ui.wait("Is that OK?")
    ui.finish()
    assert not pipe.exists() and vault.read_bytes() == before
    print("Expiry during confirmation cancelled the pending entry")
    nvim = shutil.which("nvim")
    if nvim:
        steps = home / "change.vim"
        steps.write_text("call setline(1, 'Title: Updated by nvim')\nwq\n")
        ui = Terminal("open", EDITOR=shlex.join([nvim, "-S", str(steps)]))
        ui.wait("COMMANDS")
        ui.send("edit bob\r")
        ui.wait("Updated by nvim/bob")
        ui.finish("quit\r")
        assert entry("Updated by nvim").username == "bob"
        print("Neovim and return to the refreshed dashboard passed")
    ui = Terminal("open", "--timeout", "2")
    ui.wait("COMMANDS")
    ui.send("show-entry bob\r")
    ui.wait("dummy-value")
    time.sleep(1.1)
    ui.send("\x1b[B")
    time.sleep(1.1)
    assert pipe.exists()
    ui.finish()
    assert "dummy-value" not in "\n".join(ui.screen.display)
    assert not pipe.exists()

    ui = Terminal("open")
    ui.wait("COMMANDS")
    run("lock")
    ui.finish()
    assert not pipe.exists()
    ui = Terminal("open", PASS_PROMPT="/bin/false")
    ui.proc.expect(pexpect.EOF, timeout=5)
    ui.proc.close()
    assert ui.proc.exitstatus > 0 and not pipe.exists()
    ui = Terminal("open")
    ui.wait("COMMANDS")
    ui.finish("lock\r")
    assert not pipe.exists()
    ui = Terminal("--db", str(db), "open")
    ui.wait("COMMANDS")
    second = Terminal("open", str(other))
    second.wait("COMMANDS")
    second.finish("close\r")
    ui.send("\x12")
    ui.wait("Entry list refreshed")
    assert "/bob" in "\n".join(ui.screen.display)
    ui.finish("\x18")
    assert not pipe.exists() and pipe_for(other).exists()
    run("lock")
    assert not pipe_for(other).exists()
    ui = Terminal("open", "--timeout", "0", PASS_DB=str(db))
    ui.wait("NO CACHE")
    ui.finish("\x04")
    assert not pipe.exists()
    print("Idle expiry, keyboard activity, external lock, pinned vaults and zero timeout passed")


def interop():
    xc = shutil.which("keepassxc-cli")
    if xc:
        def command(*args, data=""):
            return subprocess.run([xc, *args], input="example-master\n" + data, text=True,
                                  capture_output=True, check=True, env=env, timeout=30).stdout.strip()
        from xml.etree import ElementTree
        root = ElementTree.fromstring(command("export", "-q", "-f", "xml", db)).find("Root/Group")
        assert root.findtext("Name") == "Root"
        assert "Updated" in [s.text for s in root.findall("Entry/String[Key='Title']/Value")]
        assert command("show", "-qs", "-a", "Password", db, "Updated") == "dummy-value"
        assert len(command("show", "-qt", db, "Updated")) == 6
        command("add", "-p", "-u", "sam", db, "Second", data="from-xc\n")
        ui = Terminal("open", str(db))
        ui.wait("Second/sam")
        ui.send("show sam\r")
        ui.wait("from-xc")
        ui.finish("\rlock\r")
        print("KeePassXC read TUI writes and TOTP, then the TUI read a KeePassXC write")
    v = read()
    v.kdbx.header.value.minor_version = 0
    v.payload.inner_header.protected_stream_id.data = "salsa20"
    v.payload.inner_header.protected_stream_key.data = os.urandom(32)
    h = header(v)
    h.cipher_id.data = "chacha20"
    h.encryption_iv.data = os.urandom(12)
    d = h.kdf_parameters.data.dict
    d["$UUID"].value = kdf_uuids["aeskdf"]
    d["R"] = d.pop("I")
    d["R"].key, d["R"].value = "R", 5000
    d["R"].next_byte = 0
    for key in ("M", "P", "V"):
        del d[key]
    v.root_group.name = "Passwords"  # An existing vault keeps its original group names.
    g = v.add_group(v.root_group, "Nested")
    e = v.add_entry(g, "Legacy", "u", "history-secret")
    e.set_custom_property("TOTP", env["OTP"], protect=True)
    e.set_custom_property("custom", "αβγ&", protect=True)
    e.save_history()
    e.password = "present-secret"
    attachment = os.urandom(1100000)
    e.add_attachment(v.add_binary(attachment), "example.bin")
    v.save(external)

    ui = Terminal("open", str(external), NEW="replaced")
    ui.wait("Legacy/u")
    ui.send("otp Legacy/u\r")
    ui.wait("Copied.")
    assert clip.read_text() == "123456"
    ui.send("edit-entry Legacy/u\r")
    ui.wait("Updated/u")
    ui.send("add-entry\r")
    ui.wait("SELECT GROUP FOR NEW ENTRY")
    ui.send("\r")
    ui.wait("ADD ENTRY")
    ui.send("Top level\x13")
    ui.wait("Entry added.")
    ui.send("rekey\r")
    ui.wait("Master password changed.")
    ui.finish("lock-vault\r")
    check = read(external, "replaced")
    assert check.version == (4, 0) and check.encryption_algorithm == "chacha20"
    assert params(check) == {"$UUID": kdf_uuids["aeskdf"], "R": 5000}
    assert check.root_group.name == "Passwords"
    assert check.find_entries(title="Top level", first=True).group.uuid == check.root_group.uuid
    updated = check.find_entries(title="Updated", username="u", first=True)
    assert updated.group.uuid == g.uuid
    assert updated.group.name == "Nested" and updated.password == "present-secret"
    assert updated.custom_properties["custom"] == "αβγ&"
    assert "TOTP" not in updated.custom_properties and updated.otp == ("otpauth://totp/Updated:u?secret=" + env["OTP"] + "&period=30&digits=6&issuer=Updated")
    assert updated.attachments[0].data == attachment
    assert updated.history[0].password == "history-secret"

    content = bytearray(external.read_bytes())
    for damaged in (False, True):
        if damaged:
            content[-40] ^= 1
            external.write_bytes(content)
        ui = Terminal("open", str(external), MASTER="replaced" if damaged else "wrong")
        ui.proc.expect(pexpect.EOF, timeout=5)
        ui.proc.close()
        assert ui.proc.exitstatus > 0 and external.read_bytes() == content
    print("KDBX 4.0, ChaCha20, AES-KDF, attachments, legacy OTP, password change and corruption checks passed")


try:
    check()
    interop()
    if os.environ.get("FULL_IDLE_TEST") == "1":
        ui = Terminal("open", str(db))
        ui.wait("COMMANDS")
        start = time.monotonic()
        ui.finish("close\r")
        while pipe.exists() and time.monotonic() - start < 305:
            time.sleep(.1)
        assert not pipe.exists() and 299 <= time.monotonic() - start < 305
    print("All checks passed")
finally:
    for path in (db, other, external):
        if path.exists():
            run("lock", str(path))
    temp.cleanup()
