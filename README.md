# Gh0st

Native Qt 6 / C++20 system monitor and process-intelligence tool for Linux. **Status: Phase 6 of 6 (all planned phases implemented)** (see `docs/ARCHITECTURE.md`).

![Dashboard](docs/screenshots/dashboard.png)

<details><summary>More screenshots</summary>

| | |
|---|---|
| ![Processes](docs/screenshots/processes.png) | ![Connections](docs/screenshots/connections.png) |
| ![Packet Inspector](docs/screenshots/packets.png) | ![Security Intelligence](docs/screenshots/security.png) |
| ![Memory](docs/screenshots/memory.png) | ![Event Timeline](docs/screenshots/timeline.png) |

</details>

*Screenshots were taken inside a throwaway user/PID/network namespace with a small demo workload (a web server, a few `nc` listeners, a deleted-from-/tmp binary and an `LD_PRELOAD` example for the security page), so they show real Gh0st output without any real machine's processes, users or addresses. The packet capture is the small synthetic file used by the tests.*

**Look.** Matrix/terminal theme: phosphor green on black, monospace font, an optional animated "digital rain" background (Settings → Effects; only animates while the window is focused), scanlines, corner-bracket panels. A light "paper terminal" variant is under Settings → Theme.

## Extras after Phase 6
* **Timers & Sockets** (page 11) – systemd timers (schedule, next run and countdown, last run, what they start, failed ones tinted) and socket units (what they listen on, what they start on demand, open/accepted connections), for system and user scope. Read-only. Needs systemd 246+ for the JSON timer list; older systems get an explanatory message.
* **Exec tracing** (Timeline → "Trace every exec") – subscribes to the kernel's process-event connector, so every program start and exit is recorded the moment it happens, including processes that live for milliseconds and are invisible to the 1-second sampler. I used the process connector rather than eBPF: it needs no clang/libbpf or loaded programs and gives exactly the exec/exit stream. On kernels that require it, grant `CAP_NET_ADMIN` (`sudo setcap cap_net_admin,cap_net_raw+ep …`); the page says so if the kernel refuses. A process that is already gone when its event is read has no name or command line, and the entry says so instead of guessing. Off by default (one event per program start; heavy during compiles). The kernel may drop events under extreme load; Gh0st reports the count.
* **Packages** – `packaging/arch/PKGBUILD` (`cd packaging/arch && makepkg -f && sudo pacman -U gh0st-*.pkg.tar.zst`) and `packaging/debian/build-deb.sh` (builds a `.deb`, with or without `dpkg-deb`). Both install the binary, icon and desktop entry, and the install script grants `cap_net_raw` to the binary for packet capture, so rebuilding by hand is no longer needed. `cap_net_admin` is never granted automatically.

## Implemented (Phase 6)

* **Export** – `File → Export current view…` (Ctrl+E) saves the table you are looking at, exactly as filtered, sorted and column-selected, as CSV (values as shown), CSV (raw numbers: bytes, percentages, epoch seconds) or JSON (raw numbers). Writes are atomic (temp file + rename). Text that a spreadsheet would run as a formula (`=`, `+`, `@`, a leading `-`) gets an apostrophe prefix in CSV so opening a file can never execute anything; invalid UTF-8 in process names is repaired rather than corrupting the file. `File → Export security report (JSON)…` saves the full report with evidence, context and per-check coverage. Headless: `gh0st --page 1 --export out.json` (or `.csv`, `--export-raw`).
* **Process management** (Processes page: right-click, or Del for Terminate) – Terminate (SIGTERM), Kill (SIGKILL), Suspend (SIGSTOP), Resume (SIGCONT), nice value (priority) and CPU affinity. Every destructive action asks first with *Cancel* as the default. Root-owned processes and critical ones (PID 1, systemd user manager, display server/compositor, login manager, D-Bus, NetworkManager…) require typing the process name. Gh0st itself and kernel threads are refused with an explanation. The backend (not just the UI) enforces this: it never signals PID 0/1/-1 or itself, and it refuses when the PID no longer belongs to the process you were shown (PID reuse); signals go through a pidfd so a recycled PID cannot be hit between check and send. Failures say why (for example *permission denied: lowering a nice value needs CAP_SYS_NICE*). Gh0st never escalates privileges: to manage other users' processes, run it as that user or as root yourself.
* **Freeze with Ctrl** – hold Ctrl and every live table (processes, connections, services, …) stops moving so you can aim at a row; release it and the newest data is applied. The status bar says when tables are paused. Switching windows releases the freeze automatically.
* **Polish** – menu bar with keyboard shortcuts (Ctrl+1…9 pages, Ctrl+PgUp/PgDn, Ctrl+E, Del), Help → permissions and limits, About; named worker threads (`gh0st-sys/net/disk/svc` in `top -H`).
* **Performance** – the scanline/vignette overlay is rendered once per size instead of every rain frame: on the Processes page total CPU went from about 48 % to 16 % of one core (offscreen, rain on, interval 1 s). Typical use: Dashboard ≈ 8 %, Processes ≈ 16 %, about 80 MiB RSS; the "Track network connections" option of the Timeline costs ≈ 4 % (socket-table scan of every process each second). Turn the rain off in Settings → Effects to save more. Budgets are enforced by tests (export of 50 000 rows, full process sample, security scan).

## Implemented (Phase 5)

* **Services** – every systemd service (system and user scope): state, enabled/disabled, main PID, memory and CPU from cgroup accounting, a filter, failed units tinted, and a detail pane with the unit's properties (command, dependencies, drop-ins) and recent journal. Start / stop / restart / enable / disable run `systemctl` after a confirmation; core services (dbus, logind, display manager, NetworkManager, user@…) require typing the unit name. System scope relies on your desktop's polkit prompt, Gh0st never escalates by itself.
* **Security Intelligence** – evidence-based findings, never verdicts. Each shows the exact evidence and how it can be harmless: executables in `/tmp`, `/dev/shm`, memfd or deleted while running; processes named like kernel threads that are not; non-root processes holding capabilities; ptrace attachments; writable+executable memory; `LD_PRELOAD`/`LD_AUDIT` injection and `/etc/ld.so.preload` (known Steam/MangoHud/GameMode overlays are recognised and shown as Info); listeners reachable from the network and connections to public addresses; autostart/cron entries (newer than 7 days flagged); weak kernel hardening sysctls. Several independent Notable signals on one process raise it to Review. A "Checks run" tab lists every check, whether it ran and what it could not cover (other users' processes need root).
* **Event Timeline** – process start/exit (with parent and lifetime), connections and listeners opening/closing, interface link/address changes, service state changes. Built from consecutive samples, so times are as precise as the refresh interval; what was running at start-up is a baseline, not a burst of events. Filter by category, severity and text; pause; connection tracking can be turned off (it samples every process's sockets).

## Implemented (Phase 4)

* **Packet Inspector** – libpcap capture on one interface or `any`, kernel BPF capture filter (validated as you type), optional promiscuous mode, start/stop, list filter, a protocol tree for the selected packet with byte-range highlighting in a hex dump, and save/open of standard `.pcap` files (opening needs no privileges). Decoded: Ethernet/VLAN, Linux cooked, raw IP, ARP, IPv4/IPv6, ICMP/ICMPv6, UDP, TCP (flags, seq/ack, window, options), DNS/mDNS/LLMNR, DHCP, NTP, TLS records and the ClientHello SNI, and plain HTTP request lines. Anything else is shown as raw bytes of the named protocol; nothing is guessed.
* **Memory** – system accounting from `/proc/meminfo` and `/proc/vmstat` with explanations and paging rates, the largest processes, and a per-process address-space view (`/proc/<pid>/smaps`, falling back to `maps`): region kind, permissions, RSS/PSS/private/swap, mapped file, writable+executable regions flagged as a fact (JIT compilers do this legitimately). A **read-only** byte viewer reads up to 64 KiB from a region. Gh0st has no memory-write feature, by design. Reach it from Processes → right-click → *Inspect memory…*.
* **Disk** – per-device throughput, IOPS, busy %, latency, queue and scheduler from `/proc/diskstats` and `/sys/block`, history graphs, mounted filesystems with usage (`statvfs`, never run on network mounts), and per-process I/O from `/proc/<pid>/io`. Sampled on its own thread so a hung mount cannot stall other pages.

**Permissions (Phase 4).** Live capture needs `CAP_NET_RAW`: `sudo setcap cap_net_raw+ep build/gh0st` (or run as root); the page shows this when it is missing. Other users' `smaps` and `io` need root/`CAP_SYS_PTRACE` and are counted as unreadable. Reading bytes of another process is additionally governed by `kernel.yama.ptrace_scope`; the error says so. Packets are not attributed to processes (only DNS queries are, on the DNS page).

## Implemented (Phase 3)
* **Network** – every interface with type, state, addresses (IPv4/IPv6 with prefix and scope), MAC, MTU, link speed, live ↓/↑ rate, totals, errors and drops; throughput history graph per interface plus an all-interfaces total (loopback excluded).
* **Connections** – every TCP/UDP/raw/Unix socket with local/remote endpoint, state, queues, user, and the **owning process** (double-click or right-click → inspect). Filter by protocol, state, text; hide loopback. A *Remote host* column shows names only when they were observed in DNS answers (never by reverse lookups).
* **Ports** – listening TCP and bound UDP ports with bind address, **exposure** (loopback only / all interfaces / specific address / multicast), registered service name as a hint, owner, and the number of established connections per port.
* **DNS Monitor** – live query log (name, type, result, answers, server, latency, requesting process) captured with libpcap, with query/response pairing; plus the resolver configuration (resolv.conf, systemd-resolved upstreams, lookup order) and the sockets using DNS ports.

**Permissions (Phase 3).** Interfaces, sockets, ports and the resolver view work as a normal user. Two limits are reported in the UI rather than hidden:
* *Socket → process attribution* needs to read `/proc/<pid>/fd`. Other users' processes need root or `CAP_SYS_PTRACE`; their sockets show `?` and the page says how many processes could not be read.
* *DNS capture* needs `CAP_NET_RAW`. It never starts by itself; pressing **Start capture** either works or shows the exact reason. To grant only that capability to the binary: `sudo setcap cap_net_raw+ep ./build/gh0st` (or run as root).

**Limits.** DNS over TLS/HTTPS is encrypted and invisible to a capture (the socket table still shows the connections). DNS over TCP is decoded only when a message fits in one segment. Per-process bandwidth is not provided (it needs eBPF or netfilter accounting). Sockets are read from `/proc/net/*` — the same data `ss` shows — rather than netlink `sock_diag`; that is enough for everything listed here, but not for per-socket TCP internals (RTT, congestion window), which are not shown. The socket scan costs roughly 40 ms per refresh on a machine with 1,200 sockets and 400 processes and runs only while a socket page is visible.

## Implemented (Phase 2)
* **Process tree** – toggle on the Processes page; incremental updates keep expansion and selection.
* **Process Details** (double-click a process, or right-click → Inspect): Overview (paths, cwd, memory breakdown, fd limits, cgroup, children, parent navigation), **Threads** (TID, name, state, per-thread CPU %, priority, nice, scheduling policy, RT priority, CPU affinity, last CPU, start time), **File descriptors** (type, access mode and flags, target, position, deleted-but-open files highlighted), **Libraries** (mapped shared objects), **Environment**, **Security** (uid/gid sets, groups, no_new_privs, seccomp, tracer, full capability matrix).
* Processes that exit while inspected are reported, never crash the view. Denied reads show the reason (e.g. other users' file descriptors need root or `CAP_SYS_PTRACE`).

Not yet: process grouping, history and comparison.

## Implemented (Phase 1)
* **Dashboard** – total and per-core CPU, RAM and swap history graphs, uptime, load averages, process/thread counts, open file handles.
* **Processes** – every process with PID, PPID, name, user, state, CPU %, resident/virtual/shared memory, threads, nice, priority, start time, full command line. Sort by any column, filter box (PID/name/user/command/path), show/hide/reorder columns (right-click header), copy PID/name/command/exe via context menu. New processes flash green, exited ones red before disappearing.
* **Settings** – dark/light theme, refresh interval, privilege information.
* CPU % follows the htop convention (100 % = one full core).
* All data is read from `/proc` in a background thread. No data is simulated.

Not implemented yet: phases 4–6 (packet inspection, memory maps, disk, services, security, timeline, export, process control). They are not shown in the UI.

## App launcher

`packaging/install-launcher.sh` installs a menu entry and icon in your home directory (no root), so Gh0st shows up in the application menu and in launchers such as KDE's Ctrl+Space / KRunner.

**Running as root.** A second entry, *Gh0st (root)*, starts the same program through `pkexec` (your desktop's password prompt): every process's executable, memory map and sockets become visible, and packet capture and exec tracing work without `setcap`. Its settings are kept separately under root's home. The normal entry stays unprivileged, which is the safer default; use the root one only when you need the extra visibility. Manually: `packaging/gh0st-root`.

## Dependencies and build
**Arch Linux**
```bash
sudo pacman -S --needed base-devel cmake ninja pkgconf qt6-base libpcap
```
**Debian / Ubuntu (22.04+)**
```bash
sudo apt install build-essential cmake ninja-build pkg-config qt6-base-dev libpcap-dev
```
**Fedora**
```bash
sudo dnf install gcc-c++ cmake ninja-build pkgconf-pkg-config qt6-qtbase-devel libpcap-devel
```
Build and run:
```bash
cmake -S . -B build -G Ninja
cmake --build build
./build/gh0st
```
Install (optional): `sudo cmake --install build` (installs `gh0st` to `/usr/local/bin`).

## Permissions and limits at a glance
| Feature | Needs | Without it |
|---|---|---|
| Processes, CPU, memory, disk, interfaces | nothing | – |
| Other users' process details (exe, maps, environ, fds) | root | shown as restricted; counted in the Security page |
| Packet capture, DNS monitor | `sudo setcap cap_net_raw+ep build/gh0st` (lost on every rebuild) | the page explains how to grant it |
| Memory inspector | ptrace access to the process (your own, or root) | read-only; refuses with the reason; never writes |
| Services start/stop/enable | polkit prompt from your desktop (system scope) | the systemctl error is shown |
| Signals / nice / affinity | own processes; lowering nice or acting on others needs privileges you grant | refused with the kernel's reason |
| Event timeline | Gh0st running | no history before start; resolution = refresh interval |
| Exec tracing | process-event connector (some kernels: `CAP_NET_ADMIN`) | the page shows why it could not start |

Not covered: eBPF/audit-level exec tracing, firewall rule inspection, non-systemd init systems (Services page reports that systemctl is unavailable), BSD/macOS/Windows (the `core` layer is platform-neutral; only `platform/linux` would need a sibling).

## Testing
```bash
ctest --test-dir build --output-on-failure
```
The tests check the `/proc` parsers against fixtures (including process names containing spaces and parentheses), and
exercise the sampler on the live system: the test process finds itself, spawns a CPU-burning child and verifies PID, PPID,
command line, CPU %, started/exited detection, and that processes vanishing mid-scan or a missing `/proc` never crash it.

The `exec` test decodes kernel connector messages from synthetic buffers (truncation at every length, thousands of mutations), checks that traced pids are not reported twice by the snapshot diff, and runs a live trace of a short-lived child. `intel` also covers timers/sockets parsing and live listing.

The `export` test covers Phase 6: CSV/JSON escaping, formula-injection guard, invalid UTF-8 repair, duplicate column names, the security report JSON, the process-protection policy, **real child processes** being suspended/resumed/terminated/killed (including one that ignores SIGTERM), nice and affinity changes (and the honest error when lowering a nice value without privilege), refusal on a stale start time, on PID 1, on itself, and performance budgets. `ui_actions` drives the real confirmation dialogs offscreen (cancel does nothing, the safe default button, typed-name confirmation, refusals without dialogs). `ui_page_0…13`, `ui_export_csv/json` start the whole application offscreen on every page with live data and fail on Qt warnings.

The `intel` test covers Phase 5: systemctl parsers on fixtures, a real transient systemd **user** service (started, listed, inspected, journal read, stopped), timeline diffs on synthetic snapshots (baselines, pid reuse, TIME_WAIT noise, failed services), and the security scanner against conditions planted in child processes (binary run from /tmp then deleted, deleted binary elsewhere, LD_PRELOAD, Steam-overlay preload, writable+executable memory, a fake kernel-thread name, listening sockets) plus fixture directories for cron/autostart/ld.so.preload/sysctl.

The `system` test covers Phase 4: packet dissection (SYN with options, TLS SNI, HTTP, ARP, ICMP, DNS, truncations and random mutations), pcap save/load round trips, BPF validation, a live capture inside a private network namespace (skipped with a message if unavailable), `smaps`/`maps`/`mountinfo`/`diskstats` parsers on fixtures, live memory inspection of the test process (an anonymous half-touched mapping, a W+X mapping, a memfd, byte reads of self/child/unmapped/pid 1), and live disk statistics around a 64 MiB write.

The `net` test covers Phase 3: `/proc/net` parsers, IPv4/IPv6/UDP/TCP and DNS decoders (all truncations and thousands of random mutations of real packets), query/response pairing, the live sampler against sockets the test opens itself (TCP/UDP/IPv6/Unix, owned by the test and by a forked child), interface counters and rates measured over 1 MiB pushed through loopback, and a **real packet capture**: the test enters a private user + network namespace (where it is root and has its own loopback), runs a DNS client and server on it, and checks that the capture sees exactly one query and one response, attributes the query to the right process, and measures the latency. If unprivileged namespaces are disabled the test prints `SKIPPED` and says why.

Headless UI check / screenshot (no display needed):
```bash
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --page 1 --tree          # 0 dashboard, 1 processes, 2 details, 3 network, 4 connections, 5 ports, 6 DNS, 7 packets, 8 memory, 9 disk, 10 services, 11 timers & sockets, 12 security, 13 timeline, 14 settings
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --inspect <pid> --tab 2   # tabs: 0 overview … 5 security
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --page 4 --proto 1        # connections, TCP only
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --page 6 --dns-start      # needs CAP_NET_RAW, otherwise shows why not
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --page 7 --pcap file.pcap  # open a capture
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --page 8 --mem-pid 1234    # address space of a PID
QT_QPA_PLATFORM=offscreen ./build/gh0st --grab shot.png --page 9 --disk-tab 2      # 0 devices, 1 filesystems, 2 processes
QT_QPA_PLATFORM=offscreen ./build/gh0st --page 1 --export processes.json           # headless export of a page's table
```
