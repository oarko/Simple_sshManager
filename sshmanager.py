#!/usr/bin/env python3
"""SSH Manager - a small Qt GUI to manage ~/.ssh/config, copy keys with
ssh-copy-id, and copy an SSH lockdown script to servers.

Only these config options are edited: Host, HostName, User, IdentityFile,
IdentitiesOnly. Any other lines in the file (comments, other options, Match
blocks, Include lines...) are preserved as-is.
"""

import getpass
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from PyQt6.QtCore import QProcess, QProcessEnvironment, Qt
from PyQt6.QtGui import QFontDatabase, QIcon, QTextCursor
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout,
    QGroupBox, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QSplitter,
    QVBoxLayout, QWidget,
)

SSH_DIR = Path.home() / ".ssh"
CONFIG_PATH = SSH_DIR / "config"
BACKUP_PATH = SSH_DIR / "config.bak"
REMOTE_SCRIPT_NAME = "lockdown-ssh.sh"

# --------------------------------------------------------------------------
# Lockdown script that gets copied to the server
# --------------------------------------------------------------------------
LOCKDOWN_SCRIPT = r"""#!/usr/bin/env bash
# lockdown-ssh.sh - restrict SSH to public-key logins only, no root login.
# Run on the server with:  sudo bash ~/lockdown-ssh.sh
set -euo pipefail

SSHD_CONFIG=/etc/ssh/sshd_config
DROPIN_DIR=/etc/ssh/sshd_config.d
DROPIN=$DROPIN_DIR/00-lockdown.conf
MARK_BEGIN="# >>> lockdown-ssh.sh >>>"
MARK_END="# <<< lockdown-ssh.sh <<<"
SSHD=$(command -v sshd || echo /usr/sbin/sshd)

SETTINGS="PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AuthenticationMethods publickey"

die() { echo "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run this with sudo:  sudo bash $0"
[[ -f $SSHD_CONFIG ]] || die "$SSHD_CONFIG not found"

# --- Safety check: make sure the invoking user has an authorized key ------
TARGET_USER=${SUDO_USER:-}
if [[ -z $TARGET_USER || $TARGET_USER == root ]]; then
    read -r -p "Which (non-root) user will log in with a key? " TARGET_USER
fi
[[ -n $TARGET_USER && $TARGET_USER != root ]] || die "a non-root user is required"
USER_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
[[ -n $USER_HOME ]] || die "user '$TARGET_USER' does not exist"
AUTH_KEYS=$USER_HOME/.ssh/authorized_keys
if ! grep -qE '^[^#[:space:]]' "$AUTH_KEYS" 2>/dev/null; then
    die "$AUTH_KEYS has no keys - you would be locked out. Run ssh-copy-id first."
fi
echo "OK: $TARGET_USER has $(grep -cE '^[^#[:space:]]' "$AUTH_KEYS") key(s) in $AUTH_KEYS"

if ! id -nG "$TARGET_USER" | grep -qwE 'sudo|wheel|admin'; then
    echo "WARNING: $TARGET_USER is not in the sudo/wheel group."
    echo "         With root login disabled you may lose admin access."
    read -r -p "Continue anyway? [y/N] " ans
    [[ $ans =~ ^[Yy] ]] || exit 1
fi

# --- Back up --------------------------------------------------------------
STAMP=$(date +%Y%m%d-%H%M%S)
cp -a "$SSHD_CONFIG" "$SSHD_CONFIG.bak-$STAMP"
[[ -f $DROPIN ]] && cp -a "$DROPIN" "$DROPIN.bak-$STAMP"
echo "Backup: $SSHD_CONFIG.bak-$STAMP"

restore() {
    echo "Restoring previous configuration..."
    cp -a "$SSHD_CONFIG.bak-$STAMP" "$SSHD_CONFIG"
    if [[ -f $DROPIN.bak-$STAMP ]]; then cp -a "$DROPIN.bak-$STAMP" "$DROPIN"; else rm -f "$DROPIN"; fi
}

effective_ok() {
    local t
    t=$("$SSHD" -T 2>/dev/null) || return 1
    grep -qx 'permitrootlogin no' <<<"$t" &&
    grep -qx 'passwordauthentication no' <<<"$t" &&
    grep -qx 'kbdinteractiveauthentication no' <<<"$t"
}

# Remove any block we inserted on a previous run
sed -i "/^$MARK_BEGIN\$/,/^$MARK_END\$/d" "$SSHD_CONFIG"

# --- Method 1: drop-in file (sshd uses the first value it sees, 00- wins) --
if [[ -d $DROPIN_DIR ]] && grep -qiE '^\s*Include\s+.*sshd_config\.d' "$SSHD_CONFIG"; then
    printf '# Managed by lockdown-ssh.sh\n%s\n' "$SETTINGS" > "$DROPIN"
    chmod 644 "$DROPIN"
fi

# --- Method 2 (fallback): put settings at the very top of sshd_config -----
if ! "$SSHD" -t || ! effective_ok; then
    tmp=$(mktemp)
    { echo "$MARK_BEGIN"; echo "$SETTINGS"; echo "$MARK_END"; cat "$SSHD_CONFIG"; } > "$tmp"
    cat "$tmp" > "$SSHD_CONFIG"; rm -f "$tmp"
fi

if ! "$SSHD" -t; then restore; die "sshd config test failed, nothing changed"; fi
if ! effective_ok; then restore; die "settings did not take effect, nothing changed"; fi

# --- Apply: restart / reload sshd -----------------------------------------
# On socket-activated systems (Ubuntu 22.10+), "reload" sends SIGHUP, sshd
# re-execs, loses the socket systemd gave it and dies with "Cannot bind any
# address". So restart in that case. Restarting does not drop open sessions.
applied=no
svc=""
for unit in ssh sshd; do
    if systemctl list-unit-files "$unit.service" 2>/dev/null | grep -q "^$unit.service"; then
        svc=$unit; break
    fi
done
if [[ -n $svc ]]; then
    if systemctl is-active --quiet "$svc.socket" 2>/dev/null; then
        systemctl restart "$svc.service" && applied="restarted $svc.service (socket-activated)"
    elif systemctl is-active --quiet "$svc.service"; then
        systemctl reload "$svc.service" && applied="reloaded $svc.service"
    else
        systemctl restart "$svc.service" && applied="started $svc.service"
    fi
    # Safety net: never leave sshd dead
    sleep 1
    if ! systemctl is-active --quiet "$svc.service" && ! systemctl is-active --quiet "$svc.socket"; then
        echo "WARNING: $svc is not running, trying a restart..."
        systemctl restart "$svc.service" && applied="restarted $svc.service" ||
            echo "ERROR: could not start $svc - check: journalctl -u $svc -n 50"
    fi
elif command -v service >/dev/null; then
    (service ssh restart || service sshd restart) && applied="restarted (service)" || true
fi

echo
echo "Done. Effective settings:"
"$SSHD" -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|authenticationmethods) '
echo "sshd: $applied"
echo
echo "IMPORTANT: keep this session open and test a NEW ssh login before logging out."
echo "To undo:  sudo cp $SSHD_CONFIG.bak-$STAMP $SSHD_CONFIG && sudo rm -f $DROPIN && sudo systemctl restart ssh"
"""

# --------------------------------------------------------------------------
# ~/.ssh/config parsing / writing
# --------------------------------------------------------------------------
LINE_RE = re.compile(r"^\s*([A-Za-z]+)\s*(?:=\s*|\s+)(.*?)\s*$")
KNOWN = {"hostname", "user", "identityfile", "identitiesonly"}


def unquote(v: str) -> str:
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


def quote(v: str) -> str:
    return f'"{v}"' if " " in v else v


@dataclass
class Block:
    kind: str                      # "host" or "raw"
    alias: str = ""
    hostname: str = ""
    user: str = ""
    identityfile: str = ""
    identitiesonly: bool = False
    lines: list = field(default_factory=list)   # extra / raw lines, preserved

    def render(self) -> list:
        extra = list(self.lines)
        while extra and not extra[-1].strip():
            extra.pop()
        if self.kind == "raw":
            return extra
        out = [f"Host {self.alias}"]
        if self.hostname:
            out.append(f"\tHostName {self.hostname}")
        if self.user:
            out.append(f"\tUser {self.user}")
        if self.identityfile:
            out.append(f"\tIdentityFile {quote(self.identityfile)}")
        if self.identitiesonly:
            out.append("\tIdentitiesOnly yes")
        return out + extra


def parse_config(text: str) -> list:
    blocks = [Block("raw")]          # preamble before the first Host
    cur = blocks[0]
    for line in text.splitlines():
        m = LINE_RE.match(line)
        kw = m.group(1).lower() if m else None
        val = unquote(m.group(2)) if m else ""
        if kw == "host":
            cur = Block("host", alias=val)
            blocks.append(cur)
        elif kw == "match":
            cur = Block("raw", lines=[line])
            blocks.append(cur)
        elif cur.kind == "host" and kw in KNOWN:
            if kw == "hostname" and not cur.hostname:
                cur.hostname = val
            elif kw == "user" and not cur.user:
                cur.user = val
            elif kw == "identityfile" and not cur.identityfile:
                cur.identityfile = val
            elif kw == "identitiesonly":
                cur.identitiesonly = val.lower() == "yes"
            else:
                cur.lines.append(line)   # e.g. a 2nd IdentityFile: keep it
        else:
            cur.lines.append(line)
    return blocks


def render_config(blocks: list) -> str:
    parts = ["\n".join(b.render()) for b in blocks]
    return "\n\n".join(p for p in parts if p.strip()) + "\n"


def save_config(blocks: list) -> None:
    SSH_DIR.mkdir(mode=0o700, exist_ok=True)
    if CONFIG_PATH.exists():
        shutil.copy2(CONFIG_PATH, BACKUP_PATH)
    tmp = CONFIG_PATH.with_suffix(".tmp")
    tmp.write_text(render_config(blocks))
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------
SKIP_NAMES = {"config", "authorized_keys", "known_hosts", "environment"}


def scan_keys() -> list:
    """Return [(path_with_tilde, label)] for private keys in ~/.ssh."""
    keys = []
    if not SSH_DIR.is_dir():
        return keys
    for p in sorted(SSH_DIR.iterdir()):
        if (not p.is_file() or p.suffix in (".pub", ".bak", ".tmp", ".old")
                or p.name.split(".")[0] in SKIP_NAMES):
            continue
        try:
            with open(p, "rb") as f:
                head = f.read(200)
        except OSError:
            continue
        if b"PRIVATE KEY-----" not in head:
            continue
        ktype = "no .pub!"
        pub = p.with_name(p.name + ".pub")
        if pub.exists():
            try:
                t = pub.read_text().split()[0]
                ktype = (t.replace("ssh-", "").replace("@openssh.com", ""))
            except (OSError, IndexError):
                pass
        keys.append((f"~/.ssh/{p.name}", f"{p.name}   ({ktype})"))
    return keys


def expand(path: str) -> str:
    return os.path.expanduser(path)


def askpass_env() -> QProcessEnvironment:
    env = QProcessEnvironment.systemEnvironment()
    askpass = shutil.which("ksshaskpass") or shutil.which("ssh-askpass")
    if askpass:
        env.insert("SSH_ASKPASS", askpass)
        env.insert("SSH_ASKPASS_REQUIRE", "force")
    return env


# --------------------------------------------------------------------------
# Dialogs
# --------------------------------------------------------------------------
class NewKeyDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Generate new SSH key (ed25519)")
        self.created_path = None
        form = QFormLayout(self)
        default = "id_ed25519" if not (SSH_DIR / "id_ed25519").exists() else ""
        self.name = QLineEdit(default)
        self.name.setPlaceholderText("e.g. id_homelab")
        self.comment = QLineEdit(f"{getpass.getuser()}@{socket.gethostname()}")
        self.pw1 = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.pw2 = QLineEdit(echoMode=QLineEdit.EchoMode.Password)
        self.pw1.setPlaceholderText("leave empty for no passphrase")
        form.addRow("File name (in ~/.ssh):", self.name)
        form.addRow("Comment:", self.comment)
        form.addRow("Passphrase:", self.pw1)
        form.addRow("Confirm passphrase:", self.pw2)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.button(QDialogButtonBox.StandardButton.Ok).setText("Generate")
        bb.accepted.connect(self.generate)
        bb.rejected.connect(self.reject)
        form.addRow(bb)

    def generate(self):
        name = self.name.text().strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name.endswith(".pub"):
            QMessageBox.warning(self, "Invalid name",
                                "Use letters, digits, '.', '_' or '-' only.")
            return
        path = SSH_DIR / name
        if path.exists() or path.with_name(name + ".pub").exists():
            QMessageBox.warning(self, "Exists", f"{path} already exists.")
            return
        if self.pw1.text() != self.pw2.text():
            QMessageBox.warning(self, "Mismatch", "Passphrases do not match.")
            return
        SSH_DIR.mkdir(mode=0o700, exist_ok=True)
        r = subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-f", str(path),
             "-C", self.comment.text(), "-N", self.pw1.text()],
            capture_output=True, text=True, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            QMessageBox.critical(self, "ssh-keygen failed", r.stderr or r.stdout)
            return
        self.created_path = f"~/.ssh/{name}"
        self.accept()


class TextDialog(QDialog):
    def __init__(self, title, text, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(800, 600)
        lay = QVBoxLayout(self)
        view = QPlainTextEdit(text, readOnly=True)
        view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        lay.addWidget(view)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)


# --------------------------------------------------------------------------
# Main window
# --------------------------------------------------------------------------
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SSH Manager")
        self.setWindowIcon(QIcon.fromTheme("network-server"))
        self.resize(950, 650)
        self.blocks = []
        self.current = None        # Block being edited (None = nothing)
        self.is_new = False        # current is a not-yet-saved new host
        self.dirty = False
        self.loading = False
        self.proc = None

        # ---- left: host list
        self.list = QListWidget()
        self.list.currentItemChanged.connect(self.on_select)
        btn_add = QPushButton(QIcon.fromTheme("list-add"), "Add host")
        btn_del = QPushButton(QIcon.fromTheme("list-remove"), "Delete")
        btn_add.clicked.connect(self.add_host)
        btn_del.clicked.connect(self.delete_host)
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        hdr = QLabel(f"Hosts in {CONFIG_PATH}")
        hdr.setWordWrap(True)
        ll.addWidget(hdr)
        ll.addWidget(self.list)
        row = QHBoxLayout()
        row.addWidget(btn_add)
        row.addWidget(btn_del)
        ll.addLayout(row)

        # ---- right: editor
        self.f_alias = QLineEdit(placeholderText="short name, e.g. webserver")
        self.f_hostname = QLineEdit(placeholderText="IP address or DNS name")
        self.f_user = QLineEdit()
        self.f_key = QComboBox()
        self.f_key.setMinimumWidth(260)
        self.f_only = QCheckBox("Only use the key above (IdentitiesOnly yes)")
        btn_newkey = QPushButton(QIcon.fromTheme("document-new"), "New key…")
        btn_newkey.clicked.connect(self.new_key)
        btn_rescan = QPushButton(QIcon.fromTheme("view-refresh"), "")
        if btn_rescan.icon().isNull():
            btn_rescan.setText("Rescan")
        btn_rescan.setToolTip("Rescan ~/.ssh for keys")
        btn_rescan.clicked.connect(lambda: self.fill_keys(self.key_value()))
        keyrow = QHBoxLayout()
        keyrow.addWidget(self.f_key, 1)
        keyrow.addWidget(btn_rescan)
        keyrow.addWidget(btn_newkey)
        self.extra_label = QLabel()
        self.extra_label.setStyleSheet("color: gray;")
        self.extra_label.setWordWrap(True)

        for w in (self.f_alias, self.f_hostname, self.f_user):
            w.textEdited.connect(self.mark_dirty)
        self.f_key.currentIndexChanged.connect(self.mark_dirty)
        self.f_only.toggled.connect(self.mark_dirty)

        form = QFormLayout()
        form.addRow("Host:", self.f_alias)
        form.addRow("HostName:", self.f_hostname)
        form.addRow("User:", self.f_user)
        form.addRow("IdentityFile:", keyrow)
        form.addRow("", self.f_only)
        form.addRow("", self.extra_label)

        self.btn_save = QPushButton(QIcon.fromTheme("document-save"), "Save")
        self.btn_revert = QPushButton(QIcon.fromTheme("edit-undo"), "Revert")
        self.btn_save.clicked.connect(self.save_current)
        self.btn_revert.clicked.connect(self.revert)
        srow = QHBoxLayout()
        srow.addStretch()
        srow.addWidget(self.btn_revert)
        srow.addWidget(self.btn_save)

        self.edit_box = QGroupBox("Host settings")
        el = QVBoxLayout(self.edit_box)
        el.addLayout(form)
        el.addLayout(srow)

        # ---- actions
        self.btn_copyid = QPushButton(QIcon.fromTheme("go-up"),
                                      "1. Copy key to server (ssh-copy-id)")
        self.btn_test = QPushButton(QIcon.fromTheme("network-connect"),
                                    "2. Test key login")
        self.btn_lock = QPushButton(QIcon.fromTheme("security-high"),
                                    "3. Copy lockdown script to server")
        self.btn_view = QPushButton(QIcon.fromTheme("document-preview"),
                                    "View lockdown script")
        self.btn_copyid.clicked.connect(self.run_copy_id)
        self.btn_test.clicked.connect(self.run_test)
        self.btn_lock.clicked.connect(self.run_copy_lockdown)
        self.btn_view.clicked.connect(
            lambda: TextDialog(REMOTE_SCRIPT_NAME, LOCKDOWN_SCRIPT, self).exec())
        self.action_box = QGroupBox("Server actions")
        al = QVBoxLayout(self.action_box)
        for b in (self.btn_copyid, self.btn_test, self.btn_lock):
            al.addWidget(b)
        al.addWidget(self.btn_view)

        # ---- log
        self.log = QPlainTextEdit(readOnly=True)
        self.log.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.log.setMaximumBlockCount(5000)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        top = QHBoxLayout()
        top.addWidget(self.edit_box, 3)
        top.addWidget(self.action_box, 2)
        rl.addLayout(top)
        rl.addWidget(QLabel("Output:"))
        rl.addWidget(self.log, 1)

        split = QSplitter()
        split.addWidget(left)
        split.addWidget(right)
        split.setStretchFactor(1, 1)
        split.setSizes([240, 700])
        self.setCentralWidget(split)

        if not (shutil.which("ksshaskpass") or shutil.which("ssh-askpass")):
            self.append("WARNING: ksshaskpass not found - password prompts "
                        "will not work. Install it: sudo apt install ksshaskpass\n")
        self.load()

    # ------------------------------------------------------------- helpers
    def append(self, text):
        self.log.moveCursor(QTextCursor.MoveOperation.End)
        self.log.insertPlainText(text)
        self.log.moveCursor(QTextCursor.MoveOperation.End)

    def host_blocks(self):
        return [b for b in self.blocks if b.kind == "host"]

    def default_key(self):
        used = [b.identityfile for b in self.host_blocks() if b.identityfile]
        if used:
            return max(set(used), key=used.count)
        keys = scan_keys()
        return keys[0][0] if keys else ""

    def key_value(self):
        return self.f_key.currentData() or ""

    def fill_keys(self, select=""):
        self.loading = True
        self.f_key.clear()
        self.f_key.addItem("(none)", "")
        paths = []
        for path, label in scan_keys():
            self.f_key.addItem(label, path)
            paths.append(path)
        if select and expand(select) not in [expand(p) for p in paths]:
            self.f_key.addItem(f"{select}   (not found in ~/.ssh)", select)
        idx = 0
        for i in range(self.f_key.count()):
            d = self.f_key.itemData(i)
            if d and select and expand(d) == expand(select):
                idx = i
        self.f_key.setCurrentIndex(idx)
        self.loading = False

    def mark_dirty(self, *_):
        if not self.loading and self.current is not None:
            self.dirty = True
            self.update_buttons()

    def update_buttons(self):
        have = self.current is not None
        busy = self.proc is not None
        self.edit_box.setEnabled(have)
        self.btn_save.setEnabled(have and self.dirty)
        self.btn_revert.setEnabled(have and self.dirty)
        alias = self.current.alias if have else ""
        usable = (have and not self.is_new and bool(alias)
                  and not re.search(r"[\s*?!]", alias))
        for b in (self.btn_copyid, self.btn_test, self.btn_lock):
            b.setEnabled(usable and not busy)

    # ------------------------------------------------------------- loading
    def load(self, select_alias=None):
        try:
            text = CONFIG_PATH.read_text() if CONFIG_PATH.exists() else ""
        except OSError as e:
            QMessageBox.critical(self, "Error", f"Cannot read config:\n{e}")
            text = ""
        self.blocks = parse_config(text)
        self.refresh_list(select_alias)

    def refresh_list(self, select_alias=None):
        self.list.blockSignals(True)
        self.list.clear()
        sel = None
        for b in self.host_blocks():
            label = b.alias + (f"   ({b.hostname})" if b.hostname else "")
            it = QListWidgetItem(QIcon.fromTheme("network-server"), label)
            it.setData(Qt.ItemDataRole.UserRole, b)
            self.list.addItem(it)
            if b.alias == select_alias:
                sel = it
        self.list.blockSignals(False)
        if sel is None and self.list.count():
            sel = self.list.item(0)
        if sel:
            self.list.setCurrentItem(sel)
            self.show_block(sel.data(Qt.ItemDataRole.UserRole))
        else:
            self.show_block(None)

    def show_block(self, block, is_new=False):
        self.loading = True
        self.current = block
        self.is_new = is_new
        b = block or Block("host")
        self.f_alias.setText(b.alias)
        self.f_hostname.setText(b.hostname)
        self.f_user.setText(b.user)
        self.fill_keys(b.identityfile)
        self.loading = True
        self.f_only.setChecked(b.identitiesonly)
        n = len([l for l in b.lines if l.strip()])
        self.extra_label.setText(
            f"{n} other line(s) in this Host block will be kept unchanged."
            if n else "")
        self.loading = False
        self.dirty = is_new
        self.update_buttons()

    # ------------------------------------------------------- unsaved changes
    def confirm_discard(self):
        """Return True if it's OK to leave the current host."""
        if not self.dirty:
            return True
        r = QMessageBox.question(
            self, "Unsaved changes", "Save changes to this host?",
            QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel)
        if r == QMessageBox.StandardButton.Save:
            return self.save_current()
        return r == QMessageBox.StandardButton.Discard

    def on_select(self, item, previous):
        if self.loading:
            return
        if not self.confirm_discard():
            self.list.blockSignals(True)
            self.list.setCurrentItem(previous)
            self.list.blockSignals(False)
            return
        if self.is_new:          # discarded a new, unsaved host
            self.is_new = False
        self.show_block(item.data(Qt.ItemDataRole.UserRole) if item else None)

    def closeEvent(self, ev):
        if self.proc is not None:
            if QMessageBox.question(self, "Busy", "A command is still running. "
                                    "Quit anyway?") != QMessageBox.StandardButton.Yes:
                ev.ignore()
                return
            self.proc.kill()
        if self.confirm_discard():
            ev.accept()
        else:
            ev.ignore()

    # ------------------------------------------------------------- editing
    def add_host(self):
        if not self.confirm_discard():
            return
        b = Block("host", user=getpass.getuser(),
                  identityfile=self.default_key(), identitiesonly=True)
        self.list.blockSignals(True)
        self.list.clearSelection()
        self.list.setCurrentItem(None)
        self.list.blockSignals(False)
        self.show_block(b, is_new=True)
        self.f_alias.setFocus()

    def save_current(self):
        b = self.current
        if b is None:
            return False
        alias = " ".join(self.f_alias.text().split())
        hostname = self.f_hostname.text().strip()
        if not alias:
            QMessageBox.warning(self, "Missing", "Host (alias) is required.")
            return False
        if any(o.alias == alias for o in self.host_blocks() if o is not b):
            QMessageBox.warning(self, "Duplicate", f"Host '{alias}' already exists.")
            return False
        if not hostname and not re.search(r"[*?]", alias):
            QMessageBox.warning(self, "Missing", "HostName is required.")
            return False
        b.alias = alias
        b.hostname = hostname
        b.user = self.f_user.text().strip()
        b.identityfile = self.key_value()
        b.identitiesonly = self.f_only.isChecked()
        was_new = self.is_new
        if was_new:
            self.blocks.append(b)
        try:
            save_config(self.blocks)
        except OSError as e:
            if was_new:
                self.blocks.remove(b)
            QMessageBox.critical(self, "Error", f"Could not save:\n{e}")
            return False
        self.append(f"Saved {CONFIG_PATH} (backup: {BACKUP_PATH.name})\n")
        self.dirty = False
        self.is_new = False
        self.loading = True
        self.refresh_list(alias)
        self.loading = False
        if was_new and b.identityfile:
            if QMessageBox.question(
                    self, "Copy key?",
                    f"Copy {b.identityfile}.pub to '{alias}' now with ssh-copy-id?"
            ) == QMessageBox.StandardButton.Yes:
                self.run_copy_id()
        return True

    def revert(self):
        if self.is_new:
            self.dirty = False
            self.is_new = False
            self.refresh_list()
        else:
            self.show_block(self.current)

    def delete_host(self):
        b = self.current
        if b is None:
            return
        if self.is_new:
            self.revert()
            return
        if QMessageBox.question(self, "Delete host",
                                f"Remove '{b.alias}' from {CONFIG_PATH}?"
                                ) != QMessageBox.StandardButton.Yes:
            return
        self.blocks.remove(b)
        try:
            save_config(self.blocks)
        except OSError as e:
            QMessageBox.critical(self, "Error", f"Could not save:\n{e}")
            self.load(b.alias)
            return
        self.append(f"Deleted host '{b.alias}'\n")
        self.dirty = False
        self.refresh_list()

    def new_key(self):
        dlg = NewKeyDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.created_path:
            self.append(f"Generated new key {dlg.created_path}\n")
            self.fill_keys(dlg.created_path)
            self.mark_dirty()

    # ------------------------------------------------------------- commands
    def ready_for_action(self):
        if self.dirty and not self.save_current():
            return False
        return self.current is not None and not self.is_new

    def run(self, program, args, on_done=None):
        self.append(f"\n$ {program} {' '.join(args)}\n")
        p = QProcess(self)
        p.setProcessEnvironment(askpass_env())
        p.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        p.setStandardInputFile(QProcess.nullDevice())
        p.readyReadStandardOutput.connect(
            lambda: self.append(bytes(p.readAllStandardOutput()).decode(errors="replace")))

        def finished(code, status):
            ok = status == QProcess.ExitStatus.NormalExit and code == 0
            self.append(f"[{'OK' if ok else f'FAILED (exit {code})'}]\n")
            self.proc = None
            self.update_buttons()
            p.deleteLater()
            if on_done:
                on_done(ok)

        def error(err):
            if err == QProcess.ProcessError.FailedToStart:
                self.append(f"[could not start {program}]\n")
                self.proc = None
                self.update_buttons()

        p.finished.connect(finished)
        p.errorOccurred.connect(error)
        self.proc = p
        self.update_buttons()
        p.start(program, args)

    def run_copy_id(self):
        if not self.ready_for_action():
            return
        b = self.current
        if not b.identityfile:
            QMessageBox.warning(self, "No key", "Select an IdentityFile first.")
            return
        pub = expand(b.identityfile) + ".pub"
        if not os.path.exists(pub):
            QMessageBox.warning(self, "No public key", f"{pub} does not exist.")
            return
        self.append("A KDE dialog will ask for the server password "
                    "(and to confirm the host key on first connect).\n")
        self.run("ssh-copy-id", ["-i", pub, b.alias],
                 lambda ok: ok and self.append(
                     "Key installed. Use '2. Test key login' to verify.\n"))

    def key_only_opts(self):
        return ["-o", "PasswordAuthentication=no",
                "-o", "KbdInteractiveAuthentication=no",
                "-o", "ConnectTimeout=15"]

    def run_test(self):
        if not self.ready_for_action():
            return
        self.run("ssh", self.key_only_opts() + [
            self.current.alias,
            'echo "Key login OK: $(whoami)@$(hostname)"'])

    def run_copy_lockdown(self):
        if not self.ready_for_action():
            return
        fd, path = tempfile.mkstemp(prefix="lockdown-", suffix=".sh")
        with os.fdopen(fd, "w") as f:
            f.write(LOCKDOWN_SCRIPT)
        alias = self.current.alias
        self.append("Copying with password login disabled "
                    "(this also proves key login works)...\n")

        def done(ok):
            try:
                os.unlink(path)
            except OSError:
                pass
            if ok:
                self.append(
                    f"\nScript copied to ~/{REMOTE_SCRIPT_NAME} on '{alias}'.\n"
                    f"Run it on the server:\n"
                    f"    ssh {alias}\n"
                    f"    sudo bash ~/{REMOTE_SCRIPT_NAME}\n"
                    "Keep that session open and test a new login before "
                    "logging out.\n")
            else:
                self.append("Copy failed. If key login is not set up yet, "
                            "run '1. Copy key to server' first.\n")

        self.run("scp", self.key_only_opts() +
                 [path, f"{alias}:{REMOTE_SCRIPT_NAME}"], done)


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("SSH Manager")
    app.setDesktopFileName("sshmanager")
    w = MainWindow()
    w.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
