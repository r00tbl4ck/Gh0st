#!/bin/bash
# Builds gh0st_<version>_<arch>.deb from the working tree. Uses dpkg-deb when present (Debian/Ubuntu),
# otherwise assembles the archive with ar/tar so it can also be produced on other distributions.
# Usage: packaging/debian/build-deb.sh   (output: packaging/debian/out/)
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
out="$here/packaging/debian/out"
ver="$(sed -n 's/^project(Gh0st VERSION \([0-9.]*\).*/\1/p' "$here/CMakeLists.txt")"
case "$(uname -m)" in x86_64) arch=amd64;; aarch64) arch=arm64;; *) arch="$(uname -m)";; esac
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
stage="$work/pkg"
cmake -S "$here" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr -DPSM_BUILD_TESTS=OFF >/dev/null
cmake --build "$work/build"
DESTDIR="$stage" cmake --install "$work/build" >/dev/null
mkdir -p "$stage/DEBIAN"
size="$(du -sk "$stage" | cut -f1)"
cat > "$stage/DEBIAN/control" <<EOF
Package: gh0st
Version: $ver
Section: admin
Priority: optional
Architecture: $arch
Installed-Size: $size
Depends: libqt6widgets6 (>= 6.2), libqt6gui6, libqt6core6, libpcap0.8, libcap2-bin
Recommends: systemd
Maintainer: Gh0st local build <noreply@example.invalid>
Description: System monitor and process-intelligence tool
 Processes, network connections, packet inspection, memory, disk, systemd
 services/timers/sockets, evidence-based security findings and an event timeline.
 Packet capture uses cap_net_raw granted to the binary on install (no root run).
EOF
cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    setcap cap_net_raw+ep /usr/bin/gh0st 2>/dev/null || echo "gh0st: could not set cap_net_raw; run: sudo setcap cap_net_raw+ep /usr/bin/gh0st"
    command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications || true
fi
exit 0
EOF
chmod 755 "$stage/DEBIAN/postinst"
mkdir -p "$out"
deb="$out/gh0st_${ver}_${arch}.deb"
if command -v dpkg-deb >/dev/null; then
    dpkg-deb --root-owner-group --build "$stage" "$deb" >/dev/null
else
    ( cd "$stage/DEBIAN" && tar --owner=0 --group=0 --numeric-owner -czf "$work/control.tar.gz" . )
    ( cd "$stage" && tar --owner=0 --group=0 --numeric-owner --exclude=./DEBIAN -czf "$work/data.tar.gz" . )
    echo "2.0" > "$work/debian-binary"
    rm -f "$deb"
    ( cd "$work" && ar rc "$deb" debian-binary control.tar.gz data.tar.gz )
fi
echo "Built $deb"
