#!/bin/bash
# Installs a launcher entry (app menu / Ctrl+Space style launchers) and icon for Gh0st in your home directory.
# No root needed. Usage: packaging/install-launcher.sh [path/to/gh0st]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
bin="$(readlink -f "${1:-$here/build/gh0st}")"
[ -x "$bin" ] || { echo "Binary not found: $bin (build first: cmake --build build)"; exit 1; }
icons="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$icons" "$apps"
QT_QPA_PLATFORM=offscreen "$bin" --export-icon "$icons/gh0st.png"
cat > "$apps/gh0st.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Gh0st
GenericName=System Monitor
Comment=System monitor and process intelligence: processes, network, packets, memory, disk
Exec=$bin
Icon=gh0st
Terminal=false
Categories=System;Monitor;Security;Qt;
Keywords=process;monitor;network;packet;task manager;htop;wireshark;gh0st;
StartupWMClass=gh0st
EOF
chmod +x "$apps/gh0st.desktop"
# Second entry: the same program as root, via a polkit password prompt (pkexec).
root_wrapper="${XDG_DATA_HOME:-$HOME/.local/share}/gh0st/gh0st-root"
mkdir -p "$(dirname "$root_wrapper")"
cp "$here/packaging/gh0st-root" "$root_wrapper"
chmod +x "$root_wrapper"
cat > "$apps/gh0st-root.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Gh0st (root)
GenericName=System Monitor as administrator
Comment=Gh0st with full access to every process, packet capture and exec tracing (asks for your password)
Exec=env GH0ST_BIN=$bin $root_wrapper
Icon=gh0st
Terminal=false
Categories=System;Monitor;Security;Qt;
Keywords=gh0st;root;admin;sudo;monitor;
StartupWMClass=gh0st
EOF
chmod +x "$apps/gh0st-root.desktop"
command -v update-desktop-database >/dev/null && update-desktop-database "$apps" || true
command -v kbuildsycoca6 >/dev/null && kbuildsycoca6 >/dev/null 2>&1 || true
echo "Installed $apps/gh0st.desktop -> $bin"
echo "Also installed: 'Gh0st (root)' (asks for your password via polkit; no setcap needed)."
echo "For live packet capture run once (and again after every rebuild):  sudo setcap cap_net_raw+ep $bin"
