#include "platform/linux/linux_security.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <set>

#include "core/net.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::core {

const char* severityName(Severity s) {
    switch (s) {
        case Severity::Info: return "Info";
        case Severity::Notable: return "Notable";
        case Severity::Review: return "Review";
    }
    return "?";
}

std::unique_ptr<ISecurityScanner> createSecurityScanner() { return std::make_unique<platform::LinuxSecurityScanner>(); }

}  // namespace psm::core

namespace psm::platform {

namespace fs = std::filesystem;
using core::Finding;
using core::Severity;

namespace {

bool allDigits(const char* s) {
    if (!*s) return false;
    for (; *s; ++s)
        if (*s < '0' || *s > '9') return false;
    return true;
}

bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
bool endsWith(const std::string& s, const std::string& suf) { return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0; }

bool inTempDir(const std::string& p) {
    return startsWith(p, "/tmp/") || startsWith(p, "/var/tmp/") || startsWith(p, "/dev/shm/") || startsWith(p, "/memfd:");
}

std::string trimNl(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\0' || s.back() == ' ')) s.pop_back();
    return s;
}

std::string fmtTime(std::time_t t) {
    char b[40];
    std::tm tm{};
    localtime_r(&t, &tm);
    std::strftime(b, sizeof b, "%Y-%m-%d %H:%M", &tm);
    return b;
}

bool privateAddress(const std::string& a) {
    if (a.empty() || a == "::" || a == "0.0.0.0") return true;
    std::string v = a;
    if (startsWith(v, "::ffff:")) v = v.substr(7);
    if (v == "::1" || startsWith(v, "127.") || startsWith(v, "10.") || startsWith(v, "192.168.") || startsWith(v, "169.254.")) return true;
    if (startsWith(v, "172.")) {
        const int second = std::atoi(v.c_str() + 4);
        if (second >= 16 && second <= 31) return true;
    }
    if (startsWith(v, "fe80:") || startsWith(v, "fc") || startsWith(v, "fd")) return v.find(':') != std::string::npos;
    return false;
}

bool kernelThreadLikeName(const std::string& n) {
    static const char* pre[] = {"kworker", "ksoftirqd", "kthreadd", "migration/", "rcu_", "kswapd", "watchdog/", "cpuhp/", "khugepaged", "kcompactd", "jbd2/", "irq/"};
    for (const char* p : pre)
        if (startsWith(n, p)) return true;
    return false;
}

struct Collector {
    std::vector<Finding> findings;
    std::map<std::string, int> counts;   // check id -> findings
    std::set<std::string> ranChecks;
    std::map<std::string, std::string> notes;
    void add(Finding f) {
        ++counts[f.check];
        findings.push_back(std::move(f));
    }
};

}  // namespace

LinuxSecurityScanner::LinuxSecurityScanner(std::string procRoot, std::string etcRoot, std::string home, bool useLiveSockets)
    : proc_(std::move(procRoot)), etc_(std::move(etcRoot)), home_(std::move(home)), sockets_(useLiveSockets) {
    if (home_.empty()) {
        const char* h = std::getenv("HOME");
        home_ = h ? h : "";
    }
}

core::SecurityReportPtr LinuxSecurityScanner::scan() {
    const auto t0 = std::chrono::steady_clock::now();
    auto rep = std::make_shared<core::SecurityReport>();
    rep->timestamp = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
    rep->isRoot = geteuid() == 0;
    Collector col;
    int mapsRead = 0, mapsDenied = 0, envRead = 0, envDenied = 0;
    const std::string myUser = std::to_string(geteuid());

    static const std::set<std::string> strongCaps = {"cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_dac_override", "cap_dac_read_search",
                                                     "cap_setuid", "cap_setgid", "cap_sys_rawio", "cap_bpf", "cap_setfcap", "cap_chown", "cap_fowner"};
    static const std::set<std::string> weakCaps = {"cap_net_raw", "cap_net_admin", "cap_perfmon", "cap_sys_nice", "cap_sys_time"};

    DIR* d = ::opendir(proc_.c_str());
    if (d) {
        while (dirent* e = ::readdir(d)) {
            if (!allDigits(e->d_name)) continue;
            const int pid = std::atoi(e->d_name);
            const std::string dir = proc_ + "/" + e->d_name;
            auto statusTxt = readFile(dir + "/status", 64 * 1024);
            if (!statusTxt) continue;   // vanished
            ++rep->processesScanned;
            const auto kv = parseKeyValue(*statusTxt);
            auto kvGet = [&](const char* k) {
                auto it = kv.find(k);
                return it == kv.end() ? std::string() : it->second;
            };
            const std::string name = kvGet("Name");
            const int ppid = std::atoi(kvGet("PPid").c_str());
            const unsigned euid = unsigned(std::strtoul(kvGet("Uid").substr(kvGet("Uid").find('\t') == std::string::npos ? 0 : kvGet("Uid").find('\t') + 1).c_str(), nullptr, 10));
            const bool kthread = pid == 2 || ppid == 2;

            int lerr = 0;
            auto exeL = readLink(dir + "/exe", &lerr);
            std::string exe = exeL ? *exeL : "";
            if (!exeL && (lerr == EACCES || lerr == EPERM) && !kthread) ++rep->processesRestricted;
            const bool exeKnown = exeL.has_value();
            const bool deleted = endsWith(exe, " (deleted)");
            const std::string exePath = deleted ? exe.substr(0, exe.size() - 10) : exe;

            auto mk = [&](const char* check, Severity sev, std::string title, std::string summary) {
                Finding f;
                f.check = check;
                f.id = std::string(check) + ":" + std::to_string(pid);
                f.severity = sev;
                f.title = std::move(title);
                f.summary = std::move(summary);
                f.pid = pid;
                f.process = name;
                return f;
            };

            // --- executable location
            col.ranChecks.insert("exe-location");
            if (exeKnown && inTempDir(exePath)) {
                Finding f = mk("exe-temp-dir", Severity::Review, name + " runs a program from a temporary location",
                               "The executable lives in a world-writable temporary directory" + std::string(deleted ? " and has been deleted from disk." : "."));
                f.evidence = {{"Executable", exe}, {"Command line", trimNl(readFile(dir + "/cmdline", 4096).value_or(""))}, {"Parent PID", std::to_string(ppid)}};
                for (auto& c : f.evidence[1].second) if (c == '\0') c = ' ';
                f.context = "Installers, build tools, AppImages and test runners legitimately run from /tmp or /dev/shm. Anything can write there, so also check who started it "
                            "(parent PID), whether you recognise the file, and what the process is doing (network, children).";
                col.add(std::move(f));
            } else if (exeKnown && deleted) {
                Finding f = mk("exe-deleted", Severity::Notable, name + " runs a program whose file was deleted",
                               "The executable on disk no longer exists; the process is running the old copy from memory.");
                f.evidence = {{"Executable", exe}};
                f.context = "Very common after a package update: a long-running service keeps the old binary until it is restarted. It is also what a program that removes "
                            "itself after starting looks like. If you did not just update software, find out why the file is gone.";
                col.add(std::move(f));
            }

            // --- kernel-thread lookalikes
            col.ranChecks.insert("kernel-thread-name");
            if (!kthread && exeKnown && !exe.empty() && kernelThreadLikeName(name)) {
                Finding f = mk("kernel-thread-name", Severity::Review, name + " is named like a kernel thread but is a normal program",
                               "Kernel threads have no executable and are children of kthreadd (PID 2); this one has an executable and a different parent.");
                f.evidence = {{"Process name", name}, {"Executable", exe}, {"Parent PID", std::to_string(ppid)}};
                f.context = "Names can be set freely by any program, so this is the pattern of something imitating a kernel worker to blend into a process list. "
                            "Some tools set odd names for harmless reasons; check the executable.";
                col.add(std::move(f));
            }

            // --- capabilities of non-root processes
            col.ranChecks.insert("capabilities");
            const std::string capEff = kvGet("CapEff");
            if (!capEff.empty() && euid != 0) {
                const uint64_t mask = std::strtoull(capEff.c_str(), nullptr, 16);
                std::vector<std::string> strong, weak;
                for (const auto& c : capabilityNames(mask)) {
                    if (strongCaps.count(c)) strong.push_back(c);
                    else if (weakCaps.count(c)) weak.push_back(c);
                }
                if (!strong.empty() || !weak.empty()) {
                    std::string list;
                    for (const auto& c : strong) list += (list.empty() ? "" : ", ") + c;
                    for (const auto& c : weak) list += (list.empty() ? "" : ", ") + c;
                    Finding f = mk("capabilities", strong.empty() ? Severity::Info : Severity::Notable, name + " holds elevated capabilities without being root",
                                   "A non-root process has effective Linux capabilities that grant part of root's power.");
                    f.evidence = {{"Effective capabilities", list}, {"User ID", std::to_string(euid)}, {"Executable", exe}};
                    f.context = "Capabilities are how programs such as ping, packet-capture tools, container runtimes or desktop helpers avoid running as full root. "
                                "They normally come from a file capability on the executable (see: getcap) or from a service manager.";
                    col.add(std::move(f));
                }
            }

            // --- tracing
            col.ranChecks.insert("tracing");
            const int tracer = std::atoi(kvGet("TracerPid").c_str());
            if (tracer > 0) {
                std::string tname = trimNl(readFile(proc_ + "/" + std::to_string(tracer) + "/comm", 64).value_or("?"));
                Finding f = mk("tracing", Severity::Info, name + " is being traced by " + tname, "Another process is attached to it as a debugger (ptrace).");
                f.evidence = {{"Tracer PID", std::to_string(tracer)}, {"Tracer name", tname}};
                f.context = "Debuggers, strace and some sandbox or anti-cheat tools do this. Attaching to another process is also how code can be injected, so an unexpected tracer is worth a look.";
                col.add(std::move(f));
            }

            // --- writable + executable memory
            col.ranChecks.insert("wx-memory");
            if (auto maps = readFile(dir + "/maps", 8u << 20)) {
                ++mapsRead;
                int n = 0, fileBacked = 0;
                std::vector<std::string> samples;
                size_t pos = 0;
                while (pos < maps->size()) {
                    size_t eol = maps->find('\n', pos);
                    if (eol == std::string::npos) eol = maps->size();
                    const std::string line = maps->substr(pos, eol - pos);
                    pos = eol + 1;
                    const size_t sp = line.find(' ');
                    if (sp == std::string::npos || line.size() < sp + 5) continue;
                    const char* perms = line.c_str() + sp + 1;
                    if (perms[1] == 'w' && perms[2] == 'x') {
                        ++n;
                        const size_t slash = line.find('/');
                        const bool file = slash != std::string::npos && line.find('/', sp) != std::string::npos && line[line.size() - 1] != ']';
                        if (file && !endsWith(line, "(deleted)") ) ++fileBacked;
                        if (samples.size() < 4) samples.push_back(line.substr(0, sp) + " " + std::string(perms, 4) + (file ? line.substr(line.find('/')) : std::string(" (anonymous)")));
                    }
                }
                if (n > 0) {
                    Finding f = mk("wx-memory", fileBacked > 0 ? Severity::Notable : Severity::Info, name + " has memory that is both writable and executable",
                                   std::to_string(n) + " memory region(s) can be written to and executed at the same time.");
                    f.evidence = {{"Regions", std::to_string(n)}, {"File-backed regions", std::to_string(fileBacked)}};
                    for (size_t i = 0; i < samples.size(); ++i) f.evidence.emplace_back(i == 0 ? "Examples" : "", samples[i]);
                    f.context = "JIT compilers (browsers, Java, Node, .NET, LuaJIT, emulators, game engines) legitimately create such regions. Outside those, writable+executable memory is how "
                                "injected or unpacked code runs, which is why it is listed. A file-backed one is less usual.";
                    col.add(std::move(f));
                }
            } else {
                ++mapsDenied;
            }

            // --- environment: library injection
            col.ranChecks.insert("ld-preload");
            if (auto env = readFile(dir + "/environ", 512 * 1024)) {
                ++envRead;
                for (const auto& v : parseEnviron(*env)) {
                    if (v.name != "LD_PRELOAD" && v.name != "LD_AUDIT" && v.name != "LD_LIBRARY_PATH") continue;
                    if (v.value.empty()) continue;
                    const bool preload = v.name != "LD_LIBRARY_PATH";
                    // LD_LIBRARY_PATH is only reported when it points into a temporary directory.
                    bool tmp = false;
                    size_t p = 0;
                    while (p <= v.value.size()) {
                        size_t c = v.value.find(':', p);
                        if (c == std::string::npos) c = v.value.size();
                        if (inTempDir(v.value.substr(p, c - p) + "/")) tmp = true;
                        p = c + 1;
                    }
                    if (!preload && !tmp) continue;
                    // Overlay/performance libraries that Steam, MangoHud and GameMode inject into games are recognised by file name and
                    // reported as Info (still listed, with the path as evidence) so that every game launch does not look like an incident.
                    bool known = preload && !tmp;
                    {
                        size_t p2 = 0;
                        while (known && p2 <= v.value.size()) {
                            size_t c = v.value.find_first_of(": ", p2);
                            if (c == std::string::npos) c = v.value.size();
                            const std::string part = v.value.substr(p2, c - p2);
                            p2 = c + 1;
                            if (part.empty()) continue;
                            const std::string base = part.substr(part.find_last_of('/') == std::string::npos ? 0 : part.find_last_of('/') + 1);
                            if (base != "gameoverlayrenderer.so" && base.rfind("libMangoHud", 0) != 0 && base != "libgamemodeauto.so.0" && base != "libgamemodeauto.so") known = false;
                        }
                    }
                    Finding f = mk("ld-preload", known ? Severity::Info : (preload && tmp ? Severity::Review : Severity::Notable),
                                   known ? name + " loads a known game overlay library (" + v.name + ")" : name + " starts with " + v.name + " set",
                                   preload ? (known ? "The injected library is one of the overlay/performance libraries used by Steam, MangoHud or GameMode." : "A shared library is injected into the process at start-up.")
                                           : "Libraries are searched in a temporary directory first.");
                    f.id += ":" + v.name;
                    f.evidence = {{v.name, v.value}, {"Executable", exe}};
                    f.context = "Used by profilers, game overlays (Steam, MangoHud), compatibility layers and debugging tools. Because the injected code runs inside the process, "
                                "check that you recognise every path.";
                    col.add(std::move(f));
                }
            } else {
                ++envDenied;
            }
        }
        ::closedir(d);
    }

    // --- system-wide preload file
    col.ranChecks.insert("ld-preload");
    {
        std::error_code ec;
        const std::string pf = etc_ + "/ld.so.preload";
        if (auto txt = readFile(pf, 64 * 1024)) {
            std::string content;
            size_t pos = 0;
            while (pos < txt->size()) {
                size_t eol = txt->find('\n', pos);
                if (eol == std::string::npos) eol = txt->size();
                std::string line = txt->substr(pos, eol - pos);
                pos = eol + 1;
                const size_t h = line.find('#');
                if (h != std::string::npos) line.erase(h);
                while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r')) line.pop_back();
                if (!line.empty() && line.find_first_not_of(" \t") != std::string::npos) content += (content.empty() ? "" : "; ") + line;
            }
            if (!content.empty()) {
                Finding f;
                f.check = "ld-preload";
                f.id = "ld-preload:system";
                f.severity = Severity::Review;
                f.title = "/etc/ld.so.preload loads libraries into every program";
                f.summary = "The system-wide preload file is not empty.";
                f.evidence = {{"File", pf}, {"Libraries", content}};
                f.context = "Few systems need this file; it injects the listed libraries into every dynamically linked program. Security software and some sandboxes use it. "
                            "Anything you do not recognise here deserves attention.";
                col.add(std::move(f));
            }
        }
    }

    // --- network exposure (reuses the Phase 3 socket reader)
    if (sockets_) {
        col.ranChecks.insert("listen-exposed");
        col.ranChecks.insert("external-conns");
        auto sampler = core::createNetworkSampler();
        auto ns = sampler->sample(core::NetSockets);
        struct Agg { std::string process; std::vector<std::string> items; int count = 0; };
        std::map<int, Agg> listens, conns;
        auto fmt = [](const core::SocketInfo& s, bool remote) {
            const std::string pr = core::sockProtoName(s.proto, s.ipv6);
            auto ep = [](const std::string& a, uint16_t p) { return (a.find(':') != std::string::npos ? "[" + a + "]" : a) + ":" + std::to_string(p); };
            return remote ? pr + "  " + ep(s.localAddr, s.localPort) + " → " + ep(s.remoteAddr, s.remotePort) : pr + "  " + ep(s.localAddr, s.localPort);
        };
        for (const auto& s : ns->sockets) {
            if (s.proto == core::SockProto::Unix || s.proto == core::SockProto::Raw) continue;
            const bool exposed = (s.listening || s.bound) && (s.scope == core::BindScope::AllInterfaces || s.scope == core::BindScope::Specific);
            if (exposed) {
                auto& a = listens[s.pid];
                a.process = s.process;
                ++a.count;
                if (a.items.size() < 12) a.items.push_back(fmt(s, false));
            }
            if (s.proto == core::SockProto::Tcp && s.state == "ESTABLISHED" && !privateAddress(s.remoteAddr)) {
                auto& a = conns[s.pid];
                a.process = s.process;
                ++a.count;
                if (a.items.size() < 12) a.items.push_back(fmt(s, true));
            }
        }
        for (auto& [pid, a] : listens) {
            Finding f;
            f.check = "listen-exposed";
            f.id = "listen-exposed:" + std::to_string(pid);
            f.severity = Severity::Info;
            f.pid = pid;
            f.process = a.process;
            f.title = pid ? a.process + " accepts connections from other machines" : "Sockets reachable from the network with no readable owner";
            f.summary = std::to_string(a.count) + " socket(s) are bound to a non-loopback address" + (pid ? "." : " (the owner's descriptors need root to read).");
            for (size_t i = 0; i < a.items.size(); ++i) f.evidence.emplace_back(i == 0 ? "Listening" : "", a.items[i]);
            f.context = "Bound to an address other than 127.0.0.1/::1, so reachable from the network unless a firewall blocks it (not checked here). Expected for servers; "
                        "unexpected for a desktop application.";
            col.add(std::move(f));
        }
        for (auto& [pid, a] : conns) {
            if (pid == 0) continue;
            Finding f;
            f.check = "external-conns";
            f.id = "external-conns:" + std::to_string(pid);
            f.severity = Severity::Info;
            f.pid = pid;
            f.process = a.process;
            f.title = a.process + " has connections to public addresses";
            f.summary = std::to_string(a.count) + " established TCP connection(s) to non-private remote addresses.";
            for (size_t i = 0; i < a.items.size(); ++i) f.evidence.emplace_back(i == 0 ? "Connections" : "", a.items[i]);
            f.context = "Normal for browsers, chat, updaters and sync clients. Look for programs that should not talk to the internet, or destinations you do not recognise. "
                        "Names are not resolved here; the DNS Monitor shows what was looked up.";
            col.add(std::move(f));
        }
        if (ns->processesDenied > 0) {
            col.notes["listen-exposed"] = std::to_string(ns->processesDenied) + " processes' descriptors were unreadable, so some sockets have no owner (run as root for full attribution).";
            col.notes["external-conns"] = col.notes["listen-exposed"];
        }
    }

    // --- persistence locations
    col.ranChecks.insert("persistence");
    {
        struct Loc { std::string dir, kind; bool recurse; };
        std::vector<Loc> locs = {{home_ + "/.config/autostart", "Desktop autostart", false}, {home_ + "/.config/systemd/user", "systemd user unit", false},
                                 {etc_ + "/cron.d", "cron job", false}, {etc_ + "/cron.hourly", "cron job", false}, {etc_ + "/cron.daily", "cron job", false},
                                 {etc_ + "/cron.weekly", "cron job", false}, {etc_ + "/cron.monthly", "cron job", false}, {"/var/spool/cron", "user crontab", false},
                                 {etc_ + "/systemd/system", "systemd system unit (local)", false}, {etc_ + "/profile.d", "login shell script", false}};
        std::vector<std::pair<std::string, std::time_t>> items, recent;
        std::vector<std::string> unreadable;
        const std::time_t now = std::time(nullptr);
        auto consider = [&](const std::string& path, const std::string& kind) {
            struct stat st {};
            if (::lstat(path.c_str(), &st) != 0) return;
            if (S_ISDIR(st.st_mode)) return;
            const std::string label = kind + ": " + path + "  (modified " + fmtTime(st.st_mtime) + ")";
            items.emplace_back(label, st.st_mtime);
            if (now - st.st_mtime < 7 * 86400) recent.emplace_back(label, st.st_mtime);
        };
        for (const auto& l : locs) {
            std::error_code ec;
            if (!fs::exists(l.dir, ec)) continue;
            fs::directory_iterator it(l.dir, fs::directory_options::skip_permission_denied, ec);
            if (ec) { unreadable.push_back(l.dir); continue; }
            for (const auto& entry : it) {
                const std::string fn = entry.path().filename().string();
                if (fn == "." || fn == ".." || fn.rfind("0anacron", 0) == 0 || fn == ".placeholder") continue;
                consider(entry.path().string(), l.kind);
            }
        }
        for (const char* f : {"/crontab", "/rc.local"}) consider(etc_ + f, "startup file");
        if (!items.empty()) {
            Finding f;
            f.check = "persistence";
            f.id = "persistence:locations";
            f.severity = recent.empty() ? Severity::Info : Severity::Notable;
            f.title = "Programs configured to start automatically (" + std::to_string(items.size()) + " entries)";
            f.summary = recent.empty() ? "Entries found in the usual auto-start locations; none changed in the last 7 days."
                                       : std::to_string(recent.size()) + " of them changed in the last 7 days.";
            std::sort(items.begin(), items.end(), [](auto& a, auto& b) { return a.second > b.second; });
            for (size_t i = 0; i < items.size() && i < 25; ++i) f.evidence.emplace_back(i == 0 ? "Entries (newest first)" : "", items[i].first);
            if (items.size() > 25) f.evidence.emplace_back("", "… and " + std::to_string(items.size() - 25) + " more");
            f.context = "These are places a program can register itself to run at login or on a schedule. Review recently modified entries you did not create. "
                        "Services enabled in systemd (system scope) are on the Services page; shell start-up files (~/.bashrc and similar) are not scanned.";
            col.add(std::move(f));
        }
        if (!unreadable.empty()) {
            std::string u;
            for (auto& s : unreadable) u += (u.empty() ? "" : ", ") + s;
            col.notes["persistence"] = "Not readable without root: " + u + ".";
        }
    }

    // --- kernel hardening settings
    col.ranChecks.insert("hardening");
    {
        struct Setting { const char* path; const char* name; const char* weakWhen; Severity sev; const char* meaning; };
        const Setting settings[] = {
            {"/sys/kernel/yama/ptrace_scope", "kernel.yama.ptrace_scope", "0", Severity::Notable, "Any process may ptrace (read the memory of) any other process of the same user."},
            {"/sys/kernel/randomize_va_space", "kernel.randomize_va_space", "0", Severity::Review, "Address-space layout randomisation is off, making memory-corruption exploits easier."},
            {"/sys/kernel/kptr_restrict", "kernel.kptr_restrict", "0", Severity::Notable, "Kernel pointers are visible to unprivileged users (helps exploit development)."},
            {"/sys/kernel/dmesg_restrict", "kernel.dmesg_restrict", "0", Severity::Info, "Any user can read the kernel log, which can contain addresses and hardware details."},
            {"/sys/kernel/unprivileged_bpf_disabled", "kernel.unprivileged_bpf_disabled", "0", Severity::Notable, "Unprivileged users may load eBPF programs, a frequent source of kernel vulnerabilities."},
            {"/sys/fs/protected_symlinks", "fs.protected_symlinks", "0", Severity::Notable, "Symlink-following protections in sticky directories such as /tmp are off."},
            {"/sys/fs/protected_hardlinks", "fs.protected_hardlinks", "0", Severity::Notable, "Hard-link protections are off, allowing links to files the user does not own."},
        };
        int read = 0, weak = 0;
        for (const auto& s : settings) {
            std::string p = s.path;
            // The sysctl tree lives under /proc/sys; /sys/... above is only shorthand for the dotted name.
            std::string rel = s.name;
            std::replace(rel.begin(), rel.end(), '.', '/');
            auto v = readFile(proc_ + "/sys/" + rel, 64);
            if (!v) continue;
            ++read;
            const std::string val = trimNl(*v);
            if (val != s.weakWhen) continue;
            ++weak;
            Finding f;
            f.check = "hardening";
            f.id = std::string("hardening:") + s.name;
            f.severity = s.sev;
            f.title = std::string("Kernel setting ") + s.name + " = " + val;
            f.summary = s.meaning;
            f.evidence = {{"Setting", s.name}, {"Value", val}, {"Read from", proc_ + "/sys/" + rel}};
            f.context = "This is a configuration fact, not a sign of compromise. Some distributions or workflows (debuggers, game anti-cheat, containers) relax these on purpose.";
            col.add(std::move(f));
        }
        col.notes["hardening"] = std::to_string(read) + " settings read, " + std::to_string(weak) + " weaker than the commonly recommended value.";
    }

    // --- correlation: several independent notable signals on one process
    std::map<int, std::set<std::string>> signals;
    for (const auto& f : col.findings)
        if (f.pid > 0 && f.severity >= Severity::Notable && f.check != "listen-exposed" && f.check != "external-conns") signals[f.pid].insert(f.check);
    for (auto& f : col.findings) {
        auto it = signals.find(f.pid);
        if (f.pid > 0 && it != signals.end() && it->second.size() >= 2 && it->second.count(f.check)) {
            f.correlated = true;
            f.severity = Severity::Review;
            std::string others;
            for (const auto& c : it->second)
                if (c != f.check) others += (others.empty() ? "" : ", ") + c;
            f.evidence.emplace_back("Also flagged for this process", others);
        }
    }

    std::stable_sort(col.findings.begin(), col.findings.end(), [](const Finding& a, const Finding& b) {
        if (a.severity != b.severity) return a.severity > b.severity;
        if (a.check != b.check) return a.check < b.check;
        return a.pid < b.pid;
    });
    rep->findings = std::move(col.findings);

    struct Meta { const char* id; const char* title; const char* what; };
    const Meta metas[] = {
        {"exe-location", "Executable location", "Executables in /tmp, /var/tmp, /dev/shm or memfd, and executables deleted while running (via /proc/<pid>/exe)."},
        {"kernel-thread-name", "Kernel-thread lookalikes", "Programs named like kernel threads that are not children of kthreadd."},
        {"capabilities", "Capabilities", "Non-root processes with effective Linux capabilities (/proc/<pid>/status CapEff)."},
        {"tracing", "Tracing", "Processes with a tracer attached (TracerPid)."},
        {"wx-memory", "Writable + executable memory", "Memory regions mapped writable and executable at once (/proc/<pid>/maps)."},
        {"ld-preload", "Library injection", "LD_PRELOAD / LD_AUDIT / LD_LIBRARY_PATH in process environments and /etc/ld.so.preload."},
        {"listen-exposed", "Network exposure", "Sockets bound to non-loopback addresses (bind address only; firewalls are not inspected)."},
        {"external-conns", "Public connections", "Established TCP connections to non-private addresses."},
        {"persistence", "Auto-start locations", "Autostart, user units, cron, rc.local and profile.d entries."},
        {"hardening", "Kernel hardening", "Seven sysctl settings that weaken exploit mitigations when off."},
    };
    for (const auto& m : metas) {
        core::CheckStatus c;
        c.id = m.id;
        c.title = m.title;
        c.ran = col.ranChecks.count(m.id) > 0;
        std::string id = m.id;
        c.findings = col.counts.count(id) ? col.counts[id] : 0;
        if (id == "exe-location") c.findings = col.counts["exe-temp-dir"] + col.counts["exe-deleted"];
        c.note = m.what;
        if (!sockets_ && (id == "listen-exposed" || id == "external-conns")) { c.ran = false; c.note += "  Not run: socket reading disabled."; }
        if (col.notes.count(id)) c.note += "  " + col.notes[id];
        if (id == "wx-memory" && mapsDenied) c.note += "  " + std::to_string(mapsDenied) + " of " + std::to_string(mapsRead + mapsDenied) + " processes' maps were unreadable (other users' processes need root).";
        if (id == "ld-preload" && envDenied) c.note += "  " + std::to_string(envDenied) + " of " + std::to_string(envRead + envDenied) + " processes' environments were unreadable.";
        if (id == "exe-location" && rep->processesRestricted) c.note += "  " + std::to_string(rep->processesRestricted) + " executables could not be read.";
        rep->checks.push_back(std::move(c));
    }
    rep->costMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

}  // namespace psm::platform
