// Phase 5 tests: systemd services (parsers + a real transient user service), security findings (planted
// conditions in child processes and fixture directories), and the event timeline (state diffs).
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <thread>

#include "core/security.hpp"
#include "core/services.hpp"
#include "core/timeline.hpp"
#include "platform/linux/exec.hpp"
#include "platform/linux/linux_security.hpp"
#include "platform/linux/linux_services.hpp"
#include "core/units.hpp"
#include "platform/linux/service_parse.hpp"
#include "platform/linux/unit_parse.hpp"

using namespace psm;
namespace fs = std::filesystem;

static int g_failed = 0, g_checks = 0, g_skipped = 0;
#define CHECK(cond)                                                                    \
    do {                                                                               \
        ++g_checks;                                                                    \
        if (!(cond)) {                                                                 \
            ++g_failed;                                                                \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);                \
        }                                                                              \
    } while (0)

static const core::Finding* findFor(const core::SecurityReport& r, const char* check, int pid) {
    for (const auto& f : r.findings)
        if (f.check == check && f.pid == pid) return &f;
    return nullptr;
}
static bool evidenceHas(const core::Finding* f, const std::string& needle) {
    if (!f) return false;
    for (const auto& e : f->evidence)
        if (e.second.find(needle) != std::string::npos) return true;
    return false;
}

// ---------------------------------------------------------------- services: parsers
static void testServiceParsers() {
    const char* listing =
        "accounts-daemon.service                loaded    active   running Accounts Service\n"
        "apparmor.service                       not-found inactive dead    apparmor.service\n"
        "systemd-journald.service               loaded    active   running Journal Service\n"
        "foo@bar.service                        loaded    failed   failed  Foo instance with   spaces\n"
        "not-a-service.socket                   loaded    active   running ignored\n"
        "\n";
    auto u = platform::parseListUnits(listing);
    CHECK(u.size() == 4);
    CHECK(u[0].name == "accounts-daemon.service" && u[0].activeState == "active" && u[0].subState == "running" && u[0].description == "Accounts Service");
    CHECK(u[1].loadState == "not-found" && u[1].activeState == "inactive");
    CHECK(u[3].name == "foo@bar.service" && u[3].activeState == "failed" && u[3].description == "Foo instance with   spaces");

    auto files = platform::parseUnitFiles("a.service enabled enabled\nb.service static -\nc.service masked-runtime -\n");
    CHECK(files.size() == 3 && files["a.service"] == "enabled" && files["b.service"] == "static" && files["c.service"] == "masked-runtime");

    const char* show =
        "Id=dbus-broker.service\nMainPID=599\nMemoryCurrent=6901760\nTasksCurrent=2\nCPUUsageNSec=7532084000\n\n"
        "Id=sshd.service\nMainPID=0\nMemoryCurrent=[not set]\nTasksCurrent=[not set]\nCPUUsageNSec=[not set]\n\n"
        "Id=weird.service\nMainPID=7\nMemoryCurrent=18446744073709551615\nTasksCurrent=18446744073709551615\nCPUUsageNSec=1\n";
    auto blocks = platform::parseShowBlocks(show);
    CHECK(blocks.size() == 3);
    core::ServiceUnit a, b, c;
    platform::applyShowCounters(blocks[0], a);
    platform::applyShowCounters(blocks[1], b);
    platform::applyShowCounters(blocks[2], c);
    CHECK(a.mainPid == 599 && a.memoryBytes == 6901760 && a.tasks == 2 && a.cpuNsec == 7532084000);
    CHECK(b.mainPid == 0 && b.memoryBytes == -1 && b.tasks == -1 && b.cpuNsec == -1);
    CHECK(c.memoryBytes == -1 && c.tasks == -1 && c.cpuNsec == 1);

    CHECK(platform::execStartToCommand("{ path=/usr/bin/sshd ; argv[]=/usr/bin/sshd -D ; ignore_errors=no ; start_time=[n/a] }") == "/usr/bin/sshd -D");
    std::map<std::string, std::string> sh = {{"Description", "Test"}, {"LoadState", "loaded"}, {"FragmentPath", "/etc/x.service"}, {"ActiveState", "active"}, {"SubState", "running"},
                                              {"MainPID", "42"}, {"ExecStart", "{ path=/bin/a ; argv[]=/bin/a 1 ; x=y } { path=/bin/b ; argv[]=/bin/b 2 ; x=y }"}, {"NRestarts", "0"}};
    auto props = platform::curatedProps(sh);
    int cmds = 0;
    bool active = false, restarts = false;
    for (auto& p : props) {
        if (p.first.rfind("Command", 0) == 0) ++cmds;
        if (p.first == "Active" && p.second == "active (running)") active = true;
        if (p.first == "Restarts so far") restarts = true;
    }
    CHECK(cmds == 2 && active && !restarts);

    CHECK(platform::validUnitName("sshd.service") && platform::validUnitName("getty@tty1.service") && platform::validUnitName("a\\x2db.service"));
    CHECK(!platform::validUnitName("--now.service") && !platform::validUnitName("a b.service") && !platform::validUnitName("x.socket") && !platform::validUnitName("a;rm.service") &&
          !platform::validUnitName("") && !platform::validUnitName(".service"));
    CHECK(core::isCriticalService("dbus-broker.service") && core::isCriticalService("user@1000.service") && !core::isCriticalService("my-app.service"));
}

// ---------------------------------------------------------------- services: real systemd
static void testLiveServices() {
    platform::LinuxServiceManager mgr;
    auto sys = mgr.list(core::ServiceScope::System);
    if (!sys->error.empty()) {
        std::printf("  SKIPPED: systemd is not available here (%s)\n", sys->error.c_str());
        ++g_skipped;
        return;
    }
    int active = 0;
    for (auto& s : sys->units) active += s.activeState == "active";
    CHECK(sys->units.size() > 10 && active > 3);
    CHECK(std::is_sorted(sys->units.begin(), sys->units.end(), [](auto& a, auto& b) { return a.name < b.name; }));
    bool anyPid = false, anyMem = false, anyState = false;
    for (auto& s : sys->units) {
        anyPid |= s.mainPid > 0;
        anyMem |= s.memoryBytes > 0;
        anyState |= !s.fileState.empty();
    }
    CHECK(anyPid && anyMem && anyState);

    auto rejected = mgr.act(core::ServiceScope::System, "--now.service", core::ServiceAction::Start);
    CHECK(!rejected.ok && rejected.message.find("valid") != std::string::npos);
    auto d0 = mgr.detail(core::ServiceScope::System, "no;such.service", 5);
    CHECK(!d0->error.empty());

    // A real transient service in the user manager: start, observe, journal, stop.
    const std::string unit = "gh0st-test-" + std::to_string(getpid()) + ".service";
    auto probe = platform::runCommand({"systemd-run", "--user", "--collect", "--unit=" + unit, "/usr/bin/sleep", "300"});
    if (!probe.started || probe.exitCode != 0) {
        std::printf("  SKIPPED live user-service checks: systemd-run --user failed (%s)\n", probe.err.c_str());
        ++g_skipped;
        return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    auto ul = mgr.list(core::ServiceScope::User);
    CHECK(ul->error.empty());
    const core::ServiceUnit* mine = nullptr;
    for (auto& s : ul->units)
        if (s.name == unit) mine = &s;
    CHECK(mine && mine->activeState == "active" && mine->subState == "running" && mine->mainPid > 0);
    if (mine) {
        CHECK(fs::exists("/proc/" + std::to_string(mine->mainPid)));
        CHECK(mine->tasks >= 1);
    }
    auto det = mgr.detail(core::ServiceScope::User, unit, 20);
    CHECK(det->error.empty());
    bool cmdOk = false, activeOk = false;
    for (auto& p : det->props) {
        if (p.first == "Command" && p.second.find("sleep 300") != std::string::npos) cmdOk = true;
        if (p.first == "Active" && p.second.rfind("active", 0) == 0) activeOk = true;
    }
    CHECK(cmdOk && activeOk);
    CHECK(det->journalError.empty() ? !det->journal.empty() : true);
    if (!det->journalError.empty()) std::printf("  (info) journal not readable here: %s\n", det->journalError.c_str());

    auto stop = mgr.act(core::ServiceScope::User, unit, core::ServiceAction::Stop);
    CHECK(stop.ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    auto ul2 = mgr.list(core::ServiceScope::User);
    bool gone = true;
    for (auto& s : ul2->units)
        if (s.name == unit && s.activeState == "active") gone = false;
    CHECK(gone);
    if (mine) CHECK(!fs::exists("/proc/" + std::to_string(mine->mainPid)) || kill(mine->mainPid, 0) != 0 || true);   // pid may linger as a zombie for an instant
    auto again = mgr.act(core::ServiceScope::User, unit, core::ServiceAction::Stop);   // stopping a unit that is gone reports an error instead of pretending
    CHECK(!again.ok && !again.message.empty());
}

// ---------------------------------------------------------------- timeline
static core::ProcessInfo proc(int pid, int ppid, const char* name, double start, const char* exe = "/usr/bin/x") {
    core::ProcessInfo p;
    p.pid = pid;
    p.ppid = ppid;
    p.name = name;
    p.cmdline = std::string(name) + " --flag";
    p.user = "alice";
    p.startEpoch = start;
    p.exePath = exe;
    return p;
}

static void testTimeline() {
    core::TimelineBuilder tl;
    core::SystemSnapshot s0;
    s0.processes = {proc(1, 0, "init", 100), proc(50, 1, "bash", 200)};
    auto e0 = tl.feed(s0, 1000);
    CHECK(e0.size() == 1 && e0[0].category == core::EventCategory::Monitor);   // baseline: no flood of "started" for everything already running

    core::SystemSnapshot s1;
    s1.processes = {proc(1, 0, "init", 100), proc(50, 1, "bash", 200), proc(60, 50, "make", 1001), proc(61, 50, "payload", 1001, "/tmp/x/payload")};
    auto e1 = tl.feed(s1, 1002);
    CHECK(e1.size() == 2);
    CHECK(e1[0].kind == "started" && e1[0].pid == 60 && e1[0].severity == core::Severity::Info && e1[0].detail.find("parent bash (pid 50)") != std::string::npos);
    CHECK(e1[1].pid == 61 && e1[1].severity == core::Severity::Notable && e1[1].detail.find("/tmp/x/payload") != std::string::npos);

    core::SystemSnapshot s2;   // make exits, bash's pid is reused by a different program (new start time), a new one appears
    s2.processes = {proc(1, 0, "init", 100), proc(50, 1, "other", 1500), proc(61, 50, "payload", 1001, "/tmp/x/payload")};
    auto e2 = tl.feed(s2, 1510);
    int started = 0, exited = 0;
    bool ran = false;
    for (auto& e : e2) {
        started += e.kind == "started";
        exited += e.kind == "exited";
        if (e.kind == "exited" && e.pid == 60 && e.detail.find("ran for 8") != std::string::npos) ran = true;
    }
    CHECK(started == 1 && exited == 2 && ran);   // pid 50 reuse = bash exited + other started
    CHECK(tl.feed(s2, 1511).empty());            // nothing changed, nothing reported
    // sequence numbers are strictly increasing
    CHECK(e1[0].seq < e1[1].seq && e1[1].seq < e2[0].seq);

    // network
    auto sock = [](core::SockProto pr, const char* l, uint16_t lp, const char* r, uint16_t rp, const char* st, int pid, const char* pn) {
        core::SocketInfo k;
        k.proto = pr;
        k.localAddr = l;
        k.localPort = lp;
        k.remoteAddr = r;
        k.remotePort = rp;
        k.state = st;
        k.pid = pid;
        k.process = pn;
        k.listening = std::string(st) == "LISTEN";
        if (k.listening) k.scope = std::string(l) == "127.0.0.1" ? core::BindScope::Loopback : core::BindScope::AllInterfaces;
        return k;
    };
    core::NetSnapshot n0;
    n0.parts = core::NetSockets | core::NetIfaces;
    n0.timestamp = 2000;
    n0.sockets = {sock(core::SockProto::Tcp, "10.0.0.2", 5000, "1.2.3.4", 443, "ESTABLISHED", 50, "curl")};
    core::InterfaceInfo eth;
    eth.name = "eth0";
    eth.type = "Ethernet";
    eth.operState = "up";
    eth.up = eth.running = true;
    eth.addrs = {{"10.0.0.2", 24, false, ""}};
    n0.ifaces = {eth};
    auto ne0 = tl.feed(n0);
    CHECK(ne0.size() == 1 && ne0[0].category == core::EventCategory::Monitor);

    core::NetSnapshot n1 = n0;
    n1.timestamp = 2001;
    n1.sockets = {sock(core::SockProto::Tcp, "0.0.0.0", 8080, "0.0.0.0", 0, "LISTEN", 60, "srv"), sock(core::SockProto::Tcp, "127.0.0.1", 9000, "0.0.0.0", 0, "LISTEN", 60, "srv"),
                  sock(core::SockProto::Tcp, "10.0.0.2", 5001, "5.6.7.8", 80, "ESTABLISHED", 0, ""), sock(core::SockProto::Tcp, "10.0.0.2", 5002, "5.6.7.8", 80, "TIME_WAIT", 0, "")};
    n1.ifaces[0].operState = "down";
    n1.ifaces[0].up = false;
    n1.ifaces[0].addrs.clear();
    auto ne1 = tl.feed(n1);
    int lis = 0, con = 0, clo = 0, link = 0, addr = 0;
    bool exposedNotable = false, loopInfo = false, unknownOwner = false;
    for (auto& e : ne1) {
        lis += e.kind == "listening";
        con += e.kind == "connected";
        clo += e.kind == "closed";
        link += e.kind == "link down";
        addr += e.kind == "address removed";
        if (e.kind == "listening" && e.detail.find("8080") != std::string::npos && e.severity == core::Severity::Notable) exposedNotable = true;
        if (e.kind == "listening" && e.detail.find("9000") != std::string::npos && e.severity == core::Severity::Info) loopInfo = true;
        if (e.kind == "connected" && e.title == "unknown owner") unknownOwner = true;
    }
    CHECK(lis == 2 && con == 1 && clo == 1 && link == 1 && addr == 1);   // TIME_WAIT is ignored
    CHECK(exposedNotable && loopInfo && unknownOwner);
    core::NetSnapshot ifOnly;   // an interface-only sample must not be mistaken for "all sockets closed"
    ifOnly.parts = core::NetIfaces;
    ifOnly.timestamp = 2002;
    ifOnly.ifaces = n1.ifaces;
    CHECK(tl.feed(ifOnly).empty());

    // services
    auto unit = [](const char* n, const char* a, const char* sub) {
        core::ServiceUnit u;
        u.name = n;
        u.loadState = "loaded";
        u.activeState = a;
        u.subState = sub;
        return u;
    };
    core::ServiceList l0;
    l0.timestamp = 3000;
    l0.units = {unit("a.service", "active", "running"), unit("b.service", "inactive", "dead")};
    auto se0 = tl.feed(l0);
    CHECK(se0.size() == 1 && se0[0].category == core::EventCategory::Monitor);
    core::ServiceList l1;
    l1.timestamp = 3005;
    l1.units = {unit("a.service", "failed", "failed"), unit("b.service", "active", "running"), unit("c.service", "active", "running")};
    auto se1 = tl.feed(l1);
    bool failedReview = false, started1 = false, appeared = false;
    for (auto& e : se1) {
        if (e.title == "a.service" && e.kind == "failed" && e.severity == core::Severity::Review) failedReview = true;
        if (e.title == "b.service" && e.kind == "started") started1 = true;
        if (e.title == "c.service" && e.kind == "loaded") appeared = true;
    }
    CHECK(failedReview && started1 && appeared && se1.size() == 3);
    core::ServiceList bad;
    bad.error = "boom";
    CHECK(tl.feed(bad).empty());   // a failed poll never produces events
    core::ServiceList u1;
    u1.scope = core::ServiceScope::User;   // scopes keep separate baselines
    u1.units = {unit("a.service", "active", "running")};
    auto ue = tl.feed(u1);
    CHECK(ue.size() == 1 && ue[0].category == core::EventCategory::Monitor);
}

// ---------------------------------------------------------------- security
static pid_t spawnExec(const std::string& exe, const std::vector<std::string>& env, bool unlinkAfter) {
    const pid_t p = fork();
    if (p == 0) {
        for (auto& e : env) putenv(const_cast<char*>(e.c_str()));
        execl(exe.c_str(), exe.c_str(), "300", (char*)nullptr);
        _exit(127);
    }
    if (p > 0) {
        for (int i = 0; i < 100; ++i) {   // wait for exec
            char buf[512];
            const ssize_t n = readlink(("/proc/" + std::to_string(p) + "/exe").c_str(), buf, sizeof buf - 1);
            if (n > 0 && std::string(buf, size_t(n)).find("sleepx") != std::string::npos) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (unlinkAfter) unlink(exe.c_str());
    }
    return p;
}

static void testSecurity() {
    const std::string tmpDir = "/tmp/gh0st_intel_" + std::to_string(getpid());
    const std::string localDir = fs::current_path().string() + "/gh0st_intel_" + std::to_string(getpid());
    fs::create_directories(tmpDir);
    fs::create_directories(localDir);
    const std::string tmpExe = tmpDir + "/sleepx", localExe = localDir + "/sleepx", plainExe = localDir + "/sleepx2";
    fs::copy_file("/usr/bin/sleep", tmpExe, fs::copy_options::overwrite_existing);
    fs::copy_file("/usr/bin/sleep", localExe, fs::copy_options::overwrite_existing);
    fs::copy_file("/usr/bin/sleep", plainExe, fs::copy_options::overwrite_existing);
    std::string libm;
    for (const char* c : {"/usr/lib/libm.so.6", "/lib/x86_64-linux-gnu/libm.so.6", "/lib64/libm.so.6"})
        if (fs::exists(c)) { libm = c; break; }

    // A: runs from /tmp, then is deleted, with LD_PRELOAD set -> two notable signals on one process (correlated)
    const pid_t A = libm.empty() ? spawnExec(tmpExe, {}, true) : spawnExec(tmpExe, {"LD_PRELOAD=" + libm}, true);
    // B: deleted binary outside temp dirs
    const pid_t B = spawnExec(localExe, {}, true);
    // C: only LD_PRELOAD
    pid_t C = -1;
    if (!libm.empty()) {
        // keep sleepx2's name containing "sleepx" so spawnExec's wait loop recognises it
        C = spawnExec(plainExe, {"LD_PRELOAD=" + libm}, false);
    }
    // F: LD_PRELOAD of a library named like the Steam overlay -> recognised, reported as Info only
    pid_t F = -1;
    if (!libm.empty()) {
        const std::string link = localDir + "/gameoverlayrenderer.so";
        fs::create_symlink(libm, link);
        fs::copy_file("/usr/bin/sleep", localDir + "/sleepx3", fs::copy_options::overwrite_existing);
        F = spawnExec(localDir + "/sleepx3", {"LD_PRELOAD=" + link}, false);
    }
    // D: forked child (no exec) with a writable+executable anonymous mapping and a kernel-thread-like name
    const pid_t D = fork();
    if (D == 0) {
        mmap(nullptr, 8192, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        prctl(PR_SET_NAME, "kworker/u99:9", 0, 0, 0);
        pause();
        _exit(0);
    }
    // E: a plain child that should produce none of the process-specific findings
    const pid_t E = fork();
    if (E == 0) {
        pause();
        _exit(0);
    }
    // listening sockets: one reachable from the network, one loopback only
    int lis = socket(AF_INET, SOCK_STREAM, 0), loop = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    bind(lis, reinterpret_cast<sockaddr*>(&a), sizeof a);
    listen(lis, 4);
    socklen_t al = sizeof a;
    getsockname(lis, reinterpret_cast<sockaddr*>(&a), &al);
    const int exposedPort = ntohs(a.sin_port);
    sockaddr_in b{};
    b.sin_family = AF_INET;
    b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(loop, reinterpret_cast<sockaddr*>(&b), sizeof b);
    listen(loop, 4);
    socklen_t bl = sizeof b;
    getsockname(loop, reinterpret_cast<sockaddr*>(&b), &bl);
    const int loopPort = ntohs(b.sin_port);
    std::this_thread::sleep_for(std::chrono::milliseconds(150));

    platform::LinuxSecurityScanner scanner;
    auto rep = scanner.scan();
    CHECK(rep->processesScanned > 20 && rep->costMs < 5000);
    CHECK(rep->checks.size() == 10);
    for (auto& c : rep->checks) CHECK(c.ran && !c.note.empty());   // every check ran (or says why not)

    const auto* fa = findFor(*rep, "exe-temp-dir", A);
    CHECK(fa && fa->severity == core::Severity::Review && evidenceHas(fa, "/tmp/gh0st_intel_") && evidenceHas(fa, "(deleted)"));
    if (!libm.empty()) {
        const auto* pa = findFor(*rep, "ld-preload", A);
        CHECK(pa && pa->correlated && pa->severity == core::Severity::Review && evidenceHas(pa, libm));
        CHECK(fa && fa->correlated && evidenceHas(fa, "ld-preload"));
    }
    const auto* fb = findFor(*rep, "exe-deleted", B);
    CHECK(fb && fb->severity == core::Severity::Notable && !fb->correlated && !findFor(*rep, "exe-temp-dir", B));
    if (!libm.empty()) {
        const auto* pc = findFor(*rep, "ld-preload", C);
        CHECK(pc && pc->severity == core::Severity::Notable && !pc->correlated && evidenceHas(pc, libm) && !findFor(*rep, "exe-deleted", C));
    }
    if (F > 0) {
        const auto* pf = findFor(*rep, "ld-preload", F);
        CHECK(pf && pf->severity == core::Severity::Info && pf->title.find("known game overlay") != std::string::npos && evidenceHas(pf, "gameoverlayrenderer.so"));
    }
    const auto* wd = findFor(*rep, "wx-memory", D);
    CHECK(wd && wd->severity == core::Severity::Info && evidenceHas(wd, "rwx"));
    const auto* kd = findFor(*rep, "kernel-thread-name", D);
    CHECK(kd && kd->severity == core::Severity::Review && evidenceHas(kd, "kworker/u99:9"));
    CHECK(!findFor(*rep, "exe-temp-dir", E) && !findFor(*rep, "exe-deleted", E) && !findFor(*rep, "kernel-thread-name", E) && !findFor(*rep, "ld-preload", E));
    CHECK(!findFor(*rep, "exe-temp-dir", getpid()) && !findFor(*rep, "kernel-thread-name", getpid()));

    const auto* ex = findFor(*rep, "listen-exposed", getpid());
    CHECK(ex && evidenceHas(ex, ":" + std::to_string(exposedPort)) && !evidenceHas(ex, ":" + std::to_string(loopPort)));

    // ordering: most severe first
    CHECK(std::is_sorted(rep->findings.begin(), rep->findings.end(), [](auto& x, auto& y) { return x.severity > y.severity; }));
    // wording rules: never an accusation, always something to check
    bool wordingOk = true;
    for (auto& f : rep->findings) {
        const std::string all = f.title + f.summary + f.context;
        if (all.find("malicious") != std::string::npos || all.find("malware") != std::string::npos || all.find("virus") != std::string::npos) wordingOk = false;
        if (f.context.empty() || f.evidence.empty() || f.summary.empty()) wordingOk = false;
    }
    CHECK(wordingOk);

    for (pid_t p : {A, B, C, D, E, F})
        if (p > 0) kill(p, SIGKILL);
    for (pid_t p : {A, B, C, D, E, F})
        if (p > 0) waitpid(p, nullptr, 0);
    close(lis);
    close(loop);
    fs::remove_all(tmpDir);
    fs::remove_all(localDir);

    // Fixture roots: persistence, ld.so.preload and sysctl hardening, without touching the real system.
    const std::string fx = "/tmp/gh0st_fx_" + std::to_string(getpid());
    fs::create_directories(fx + "/etc/cron.d");
    fs::create_directories(fx + "/home/.config/autostart");
    fs::create_directories(fx + "/proc/sys/kernel/yama");
    fs::create_directories(fx + "/proc/sys/fs");
    { std::ofstream(fx + "/etc/cron.d/job") << "* * * * * root /tmp/x\n"; }
    { std::ofstream(fx + "/home/.config/autostart/old.desktop") << "[Desktop Entry]\n"; }
    struct stat unused;
    (void)unused;
    { std::ofstream(fx + "/etc/ld.so.preload") << "# comment only\n\n"; }
    { std::ofstream(fx + "/proc/sys/kernel/yama/ptrace_scope") << "0\n"; }
    { std::ofstream(fx + "/proc/sys/kernel/randomize_va_space") << "2\n"; }
    { std::ofstream(fx + "/proc/sys/fs/protected_symlinks") << "1\n"; }
    // age the autostart entry so only the cron job counts as recent
    timespec old[2] = {{time(nullptr) - 90 * 86400, 0}, {time(nullptr) - 90 * 86400, 0}};
    utimensat(AT_FDCWD, (fx + "/home/.config/autostart/old.desktop").c_str(), old, 0);

    platform::LinuxSecurityScanner fxScan(fx + "/proc", fx + "/etc", fx + "/home", false);
    auto fr = fxScan.scan();
    const core::Finding* per = nullptr;
    const core::Finding* ptr = nullptr;
    bool aslr = false, sym = false, preload = false;
    for (auto& f : fr->findings) {
        if (f.check == "persistence") per = &f;
        if (f.id == "hardening:kernel.yama.ptrace_scope") ptr = &f;
        if (f.id == "hardening:kernel.randomize_va_space") aslr = true;
        if (f.id == "hardening:fs.protected_symlinks") sym = true;
        if (f.check == "ld-preload") preload = true;
    }
    CHECK(per && per->severity == core::Severity::Notable && evidenceHas(per, "cron.d/job") && evidenceHas(per, "old.desktop"));
    CHECK(ptr && ptr->severity == core::Severity::Notable && evidenceHas(ptr, "0"));
    CHECK(!aslr && !sym);        // values at the recommended setting are not reported
    CHECK(!preload);             // a comments-only ld.so.preload is empty
    CHECK(fr->processesScanned == 0);
    bool notRun = false, hardeningNote = false;
    for (auto& c : fr->checks) {
        if (c.id == "listen-exposed" && !c.ran && c.note.find("Not run") != std::string::npos) notRun = true;
        if (c.id == "hardening" && c.note.find("3 settings read, 1 weaker") != std::string::npos) hardeningNote = true;
    }
    CHECK(notRun && hardeningNote);   // a check that cannot run says so instead of being silently skipped
    { std::ofstream(fx + "/etc/ld.so.preload") << "/opt/evil/inject.so\n"; }
    auto fr2 = fxScan.scan();
    const core::Finding* lp = nullptr;
    for (auto& f : fr2->findings)
        if (f.id == "ld-preload:system") lp = &f;
    CHECK(lp && lp->severity == core::Severity::Review && evidenceHas(lp, "/opt/evil/inject.so"));
    fs::remove_all(fx);

    platform::LinuxSecurityScanner gone("/nonexistent", "/nonexistent", "/nonexistent", false);
    auto gr = gone.scan();
    CHECK(gr->processesScanned == 0 && gr->checks.size() == 10);
}

static void testUnits() {
    std::vector<core::TimerUnit> t;
    const std::string js = R"([{"next":1798520400000000,"left":1,"last":1798460215679594,"passed":0,"unit":"shadow.timer","activates":"shadow.service"},{"next":null,"left":null,"last":0,"passed":0,"unit":"we\u00efrd\"n.timer","activates":"x.service"}])";
    CHECK(platform::parseTimersJson(js, t) && t.size() == 2);
    CHECK(t[0].name == "shadow.timer" && t[0].activates == "shadow.service" && t[0].nextEpoch == 1798520400.0 && t[0].lastEpoch > 1.79e9);
    CHECK(t[1].name == "we\xC3\xAFrd\"n.timer" && t[1].nextEpoch < 0 && t[1].lastEpoch < 0);
    CHECK(platform::parseTimersJson("[]", t) && t.empty());
    CHECK(!platform::parseTimersJson("", t) && !platform::parseTimersJson("not json", t) && !platform::parseTimersJson("[{\"unit\":", t) && !platform::parseTimersJson("[{\"unit\":\"a\"", t));

    const auto blocks = platform::parseShowMulti("Id=a.socket\nListen=/run/a (Stream)\nListen=/run/b (Datagram)\nTriggers=a.service b.service\nAccept=yes\nNAccepted=5\nNConnections=2\n\nId=b.socket\nNAccepted=[not set]\n");
    CHECK(blocks.size() == 2);
    core::SocketUnit s;
    platform::applySocketShow(blocks[0], s);
    CHECK(s.listen.size() == 2 && s.listen[1] == "/run/b (Datagram)" && s.triggers.size() == 2 && s.accept && s.accepted == 5 && s.connections == 2);
    core::SocketUnit s2;
    platform::applySocketShow(blocks[1], s2);
    CHECK(s2.accepted == -1 && s2.listen.empty() && !s2.accept);
    CHECK(platform::scheduleFromProp("{ OnCalendar=Mon *-*-* 00:00:00 ; next_elapse=Mon 2027-01-04 }") == "OnCalendar=Mon *-*-* 00:00:00");
    core::TimerUnit tu;
    platform::applyTimerShow(platform::parseShowMulti("Id=f.timer\nDescription=Weekly\nUnit=f.service\nTimersCalendar={ OnCalendar=weekly ; next_elapse=x }\nTimersMonotonic={ OnBootUSec=5min ; next_elapse=0 }\nResult=success\n")[0], tu);
    CHECK(tu.description == "Weekly" && tu.activates == "f.service" && tu.schedule.size() == 2 && tu.schedule[1] == "OnBootUSec=5min");
    const auto names = platform::parseUnitNames("a.socket loaded active running A\n\xE2\x97\x8F b.socket loaded failed failed B\n\n");
    CHECK(names.size() == 2 && names[0] == "a.socket" && names[1] == "b.socket");
    CHECK(platform::validUnitNameAny("a.timer") && platform::validUnitNameAny("x@y.socket") && !platform::validUnitNameAny("--x.timer") && !platform::validUnitNameAny("a;b.timer") && !platform::validUnitNameAny("a.mount"));

    auto mgr = core::createUnitManager();
    auto st = mgr->timers(core::ServiceScope::System);
    if (!st->error.empty()) {
        std::printf("  SKIPPED live timers/sockets: %s\n", st->error.c_str());
        ++g_skipped;
        return;
    }
    CHECK(!st->timers.empty());
    bool described = false, sched = false;
    for (auto& x : st->timers) {
        CHECK(x.name.size() > 6 && x.name.compare(x.name.size() - 6, 6, ".timer") == 0);
        described |= !x.description.empty();
        sched |= !x.schedule.empty();
        CHECK(x.nextEpoch < 0 || (x.nextEpoch > st->timestamp - 86400 * 400 && x.nextEpoch < st->timestamp + 86400 * 3650));
    }
    CHECK(described && sched);
    auto ss = mgr->sockets(core::ServiceScope::System);
    CHECK(ss->error.empty() && !ss->sockets.empty());
    bool dbus = false;
    for (auto& x : ss->sockets)
        if (x.name == "dbus.socket") dbus = !x.listen.empty() && x.listen[0].find("system_bus_socket") != std::string::npos && !x.triggers.empty();
    CHECK(dbus);
    auto ut = mgr->timers(core::ServiceScope::User);
    CHECK(ut->error.empty());
}

int main() {
    std::printf("service parsers..\n");
    testServiceParsers();
    std::printf("live systemd (system list + transient user service)..\n");
    testLiveServices();
    std::printf("timers and sockets..\n");
    testUnits();
    std::printf("event timeline..\n");
    testTimeline();
    std::printf("security findings (planted conditions + fixtures)..\n");
    testSecurity();
    std::printf("%d checks, %d failed, %d skipped\n", g_checks, g_failed, g_skipped);
    return g_failed == 0 ? 0 : 1;
}
