#!/usr/bin/env bash
# Installs SSH Manager into ~/.local so it appears in the KDE application menu.
set -euo pipefail
cd "$(dirname "$0")"
install -Dm755 sshmanager.py "$HOME/.local/bin/sshmanager"
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/sshmanager.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=SSH Manager
GenericName=SSH Config Manager
Comment=Manage ~/.ssh/config, copy keys and lock down servers
Exec=$HOME/.local/bin/sshmanager
Icon=network-server
Terminal=false
Categories=Network;System;Utility;
Keywords=ssh;config;key;server;
DESKTOP
command -v update-desktop-database >/dev/null && update-desktop-database "$HOME/.local/share/applications" || true
missing=()
python3 -c "import PyQt6.QtWidgets" 2>/dev/null || missing+=(python3-pyqt6)
command -v ksshaskpass >/dev/null || missing+=(ksshaskpass)
command -v ssh-copy-id >/dev/null || missing+=(openssh-client)
if ((${#missing[@]})); then echo "Missing packages - install with: sudo apt install ${missing[*]}"; fi
echo "Installed. Launch 'SSH Manager' from the KDE menu or run: ~/.local/bin/sshmanager"
