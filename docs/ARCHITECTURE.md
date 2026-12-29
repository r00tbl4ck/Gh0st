# Gh0st – architecture and plan

## Technology choices
| Concern | Choice | Why |
|---|---|---|
| Language | C++20 | Required; `std::from_chars`, `std::optional`, `<chrono>` |
| GUI | Qt 6 Widgets | Mature, fast tables/trees (model/view), Fusion style + QSS theming, Windows port later |
| Graphs | Custom `QPainter` widget | Qt Charts is a separate package; drawing is ~150 lines and costs no dependency |
| Linux data | `/proc`, `/sys` `/proc/net/*`, libpcap (DNS capture; packet inspection in Phase 4); later: systemd D-Bus via QtDBus, eBPF optional | No root needed for most data |
| Build | CMake ≥ 3.21 (+ Ninja) | |
| Tests | Dependency-free runner (`ctest`) | Parsers tested on fixtures; sampler tested on the live system |

## Layers (dependencies point downward only)
```
ui/            Qt widgets, models, theme            -> core, Qt
core/          platform-neutral types, ISystemSampler, INetworkSampler, IDnsCapture, DNS + IP decoders, formatting     (no Qt)
platform/linux procfs readers/parsers, LinuxSampler, /proc/net parsers, socket owner mapping, libpcap capture (no Qt)
```
* `core::SystemSnapshot` is an immutable value passed as `shared_ptr<const>` from the monitor thread to the GUI.
* `ui::SystemMonitor` lives in a worker `QThread`; the GUI thread never touches `/proc`.
* `core::IProcessInspector` is the on-demand counterpart of the sampler: it inspects only the process shown on the Details page, in the monitor thread, with per-section error reporting (`Inspection::errors`).
* A Windows backend will implement `core::ISystemSampler` in `platform/windows/` and be selected by the factory in CMake. Nothing in `ui/` or `core/` includes Linux headers.
* Future subsystems (network, security, services) each get a `core` interface + `platform/linux` implementation + a UI page, so they stay separable.

## Directory layout
```
CMakeLists.txt
src/main.cpp
src/core/            types.hpp  inspect.hpp  net.hpp  dns.{hpp,cpp}  ip.{hpp,cpp}  format.{hpp,cpp}
src/platform/linux/  procfs.{hpp,cpp}  linux_sampler.{hpp,cpp}  linux_inspector.{hpp,cpp}  sampler_factory.cpp
                     net_parse  net_owner  linux_net  linux_dns_capture
src/ui/              main_window, dashboard_page, processes_page, settings_page,
                     process_table_model, graph_widget, stat_card, system_monitor, theme,
                     network_monitor, network_page, connections_page, ports_page, dns_page, net_util, inspect_table
tests/test_core.cpp  tests/test_net.cpp
docs/
```

## Robustness rules
* Every `/proc/<pid>/*` read may fail (process exited, EACCES). Failures skip the item or mark it `metadataRestricted`; they never throw.
* Per-process `cmdline`/`exe` are cached and re-read only for new PIDs or when `comm` changes (exec).
* PID reuse is detected through `starttime`.
* Process rows are merged into the table model (not reset) so selection/scroll survive refreshes.

## Roadmap
| Phase | Scope | Status |
|---|---|---|
| 1 | Architecture, window, dashboard (CPU/per-core/RAM/swap/load/uptime/threads/FDs), process list with live CPU/RAM, new/exited highlighting, search/sort, themes | **done** |
| 2 | Process details page (overview, threads, file descriptors, libraries, environment, ids + capabilities), process tree, inspect/exit handling | **done** |
| 3 | Connections (`/proc/net` + inode→PID mapping), ports and exposure, DNS monitor (libpcap), interfaces and throughput | **done** |
| 4 | Packet capture (libpcap, needs CAP_NET_RAW), memory maps, disk I/O | **done** |
| 5 | systemd services, security heuristics with evidence, event timeline | **done** |
| 6 | CSV/JSON export, signal/priority/affinity controls with confirmation, optimization, polish | **done** |

The sidebar only lists pages that exist; unfinished features are not stubbed in the UI.

## Privilege model (Phase 1)
Everything implemented runs as a normal user. Limitation: `/proc/<pid>/exe` of other users' processes is unreadable
without root/`CAP_SYS_PTRACE`; such rows show the command line only and the context menu says "access denied".
Features planned later will document their needs (e.g. packet capture: `CAP_NET_RAW`; other users' fds/maps: `CAP_SYS_PTRACE`).

## Phase 2 notes
* Threads, file descriptors, libraries and environment are tabs of **Process Details** rather than separate sidebar pages: they are always about one process.
* Live tabs (Overview, Threads, File descriptors) refresh with the sampling interval; Libraries and Environment are read once per visit (Refresh button re-reads).
* `/proc/<pid>/{fd,environ,maps}` of other users' processes need root or `CAP_SYS_PTRACE`; the tab then shows the reason instead of data. Overview, threads and capabilities remain readable.
* `memfd` files are reported by the kernel as "(deleted)"; they are typed *Memory file (memfd)* and not counted as deleted-but-open files.
* The tree view orders siblings by PID; use the flat view to sort by other columns. Typing a filter switches back to the flat list.
* Not done from the original Phase 2 wish-list: process grouping, process history, process comparison.

## Phase 3 notes
* **Two worker threads.** `SystemMonitor` (processes) and `NetworkMonitor` (network). Attributing sockets to processes means reading every `/proc/<pid>/fd`, which must not delay process sampling. Interfaces are sampled continuously (cheap, feeds the history graphs); the socket table only while Connections, Ports or DNS Monitor is the visible page.
* **Sources.** `/proc/net/{tcp,tcp6,udp,udp6,udplite,udplite6,raw,raw6,unix,dev}`, `getifaddrs`, `/sys/class/net/*`. Netlink `sock_diag` was considered and not used: it returns the same socket list but adds only per-socket TCP internals that no page shows; `/proc/net` keeps the parsers pure and fixture-testable.
* **Attribution.** inode → owner via `socket:[inode]` links. When several processes share a socket (fork), the lowest PID is shown with a "+N" marker. Sockets in TIME_WAIT have inode 0 and are held by the kernel, so they show *kernel*, not a missing owner. Unreadable processes are counted and reported on every page that shows owners.
* **Exposure** is derived from the bind address only (loopback / all interfaces / one address / multicast group); firewall rules are not read and the UI says so.
* **DNS capture.** libpcap on `any`, filter `(udp or tcp) and (port 53 or 5353 or 5355)`, non-promiscuous, immediate mode. Frames from Ethernet, Linux cooked v1/v2 and raw-IP link types are decoded; the loopback duplicate (outgoing copy) is dropped. Queries are attributed to the sending socket's owner at capture time (a short cache avoids rescanning for each packet); responses are paired to queries by transport, DNS id and the two endpoints, and latency is the difference of the capture timestamps. mDNS answers are never paired.
* **Privacy.** Gh0st sends no DNS traffic of its own: host names in the Connections table come only from answers the capture has already observed, and capture never starts unless the user presses the button.
* **Not done:** per-process bandwidth, DNS over TLS/HTTPS visibility, TCP stream reassembly for DNS, IPv4 fragment reassembly, interface-specific capture selection (always `any`).

## Phase 4 notes
* `core/packet.*` holds the dissector (pure functions over bytes, fuzz-tested), `core/memory.hpp` and `core/disk.hpp` the interfaces; Linux backends are `linux_packet_capture`, `linux_memory`, `linux_disk` with text parsers in `sys_parse` so they are testable on fixtures.
* Threads: `PacketMonitor` shares the network worker (polls libpcap every 40 ms), `MemoryMonitor` runs on the system worker and refreshes only while the Memory page is visible, `DiskMonitor` has its own thread because `statvfs` can block on a dead mount.
* Capture on `any` uses cooked-capture v2 so each packet carries its interface. Loopback frames seen twice by `any` are de-duplicated. The packet list is capped at 100,000 packets; reaching the cap stops the capture and says so.
* The memory inspector has no write API at all. `readBytes` uses `pread` on `/proc/<pid>/mem`, limited to 64 KiB per call.
* Not done: per-packet process attribution, TCP stream reassembly, pcapng, memory search/string extraction, per-device latency on kernels without the needed counters (shown as —).

## Phase 5 notes
* Services use `systemctl`/`journalctl` through `platform/linux/exec` (argv only, no shell, timeouts). Pure parsers live in `service_parse` and are fixture-tested. `list-unit-files` is slow, so its result is cached for a minute. Unit names are validated before they reach systemctl.
* `ServicesMonitor` and `SecurityMonitor` share a worker thread. Both scopes are polled (every ~6 s, 2.5 s while the Services page is visible) so the timeline sees user services too.
* The security scanner is on demand (a scan reads maps/environ of every readable process). Findings carry evidence and context; correlation raises a process to Review only when two independent Notable-or-higher checks fire. Every check appears in the report whether or not it ran.
* `core/timeline` is a pure diff engine (`TimelineBuilder`), unit-tested without a GUI. Network events need the socket table, which is sampled continuously only while the Timeline's "Track network connections" option is on.
* Not done: eBPF/audit-based exec tracing (would catch sub-interval processes), systemd timers/sockets/mounts, service dependency graph, signature or reputation lookups.

## Phase 6 notes
* `core/export` is pure (table model -> CSV/JSON strings); `ui/export_util` reads the visible QTableView through its proxy (visual column order, hidden columns skipped, raw value from `Qt::UserRole+1`).
* `core/proccontrol` holds the safety policy (`classifyProcess`) so UI and backend agree; `platform/linux/linux_proccontrol` enforces the hard refusals and uses `pidfd_open`/`pidfd_send_signal`. nice/affinity have no pidfd variant, so they are checked against the start time immediately before the syscall (a window of microseconds, documented). `ui/process_actions` owns the dialogs; the calls are single syscalls and run on the GUI thread.
* Performance: the dominant cost was repainting scanlines (`drawLines` fans out to Qt's raster thread pool) on every rain frame; the overlay is now a cached pixmap keyed by size and theme.

## Post-Phase-6 notes
* `core/units` + `platform/linux/{unit_parse,linux_units}`: timers come from `systemctl list-timers --output=json` (a small purpose-built JSON reader, fuzz-free fixtures in `test_intel`), enriched by `systemctl show`; sockets from `list-units --type=socket` + `show` with repeated `Listen=` keys preserved. `ServicesMonitor` polls them only while their page is visible.
* `core/exectrace` + `platform/linux/{exec_parse,linux_exectrace}`: NETLINK_CONNECTOR / CN_IDX_PROC. The decoder is pure and bounds-checked; thread exits and forks are dropped. `ExecMonitor` runs on its own thread (150 ms poll, 4 MiB socket buffer, ENOBUFS counted as lost). `TimelineBuilder` remembers traced pids for 60 s so the snapshot diff does not duplicate them, while still reporting exits the trace missed.
