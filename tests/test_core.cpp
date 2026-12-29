// Dependency-free test runner: parsers are checked against fixtures, the sampler
// against the live /proc of the machine running the tests (no mocked data).
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <chrono>

#include "core/format.hpp"
#include <fcntl.h>
#include <sys/mman.h>
#include <pthread.h>

#include <atomic>
#include <string>

#include "platform/linux/linux_inspector.hpp"
#include "platform/linux/linux_sampler.hpp"
#include "platform/linux/procfs.hpp"

using namespace psm;

static int g_failed = 0, g_checks = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_failed;                                                          \
            std::fprintf(stderr, "FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

static void testProcStat() {
    const char* txt =
        "cpu  100 10 50 800 40 0 0 0 0 0\n"
        "cpu0 60 5 30 400 20 0 0 0 0 0\n"
        "cpu1 40 5 20 400 20 0 0 0 0 0\n"
        "intr 1 2 3\nbtime 1700000000\nprocesses 99\n";
    auto s = platform::parseProcStat(txt);
    CHECK(s.has_value());
    CHECK(s->cores.size() == 2);
    CHECK(s->total.user == 100 && s->total.idle == 800 && s->total.iowait == 40);
    CHECK(s->bootTime == 1700000000ull);
    CHECK(!platform::parseProcStat("garbage\n").has_value());

    platform::CpuTimes a{100, 0, 0, 800, 0, 0, 0, 0}, b{150, 0, 50, 900, 0, 0, 0, 0};
    // delta total 200 (900 -> 1100), delta idle 100 -> 50% busy
    CHECK(std::fabs(platform::cpuUsagePercent(a, b) - 50.0) < 1e-9);
    CHECK(platform::cpuUsagePercent(a, a) == 0.0);
}

static void testMemInfo() {
    const char* txt =
        "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    9000000 kB\n"
        "Buffers:          100000 kB\nCached:          5000000 kB\nSwapTotal:       4000000 kB\n"
        "SwapFree:        3000000 kB\nShmem: 123 kB\nSReclaimable: 77 kB\n";
    auto m = platform::parseMemInfo(txt);
    CHECK(m.has_value());
    CHECK(m->totalKb == 16000000 && m->availableKb == 9000000);
    CHECK(m->usedKb() == 7000000);
    CHECK(m->swapUsedKb() == 1000000);
    CHECK(m->shmemKb == 123 && m->sreclaimableKb == 77);
    // pre-3.14 kernels: no MemAvailable
    auto old = platform::parseMemInfo("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 15 kB\n");
    CHECK(old && old->availableKb == 30);
    CHECK(!platform::parseMemInfo("nothing here").has_value());
}

static void testSmallParsers() {
    auto l = platform::parseLoadAvg("0.52 0.40 0.31 3/812 12345\n");
    CHECK(l && std::fabs(l->one - 0.52) < 1e-9 && l->runnable == 3 && l->totalTasks == 812);
    CHECK(!platform::parseLoadAvg("x").has_value());
    auto u = platform::parseUptime("12345.67 99999.00\n");
    CHECK(u && std::fabs(*u - 12345.67) < 1e-6);
    auto sm = platform::parseStatM("100 20 5 1 0 30 0\n");
    CHECK(sm && sm->sizePages == 100 && sm->residentPages == 20 && sm->sharedPages == 5);
    CHECK(platform::cmdlineToString(std::string("a\0b c\0", 6)) == "a b c");
}

static void testPidStat() {
    // comm intentionally contains spaces and parentheses
    const char* line =
        "4242 (we ird) na)me) S 1 4242 4242 0 -1 4194560 100 0 0 0 7 3 0 0 20 -5 4 0 "
        "123456 1048576 256 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 2 0 0 0 0 0\n";
    auto p = platform::parseProcPidStat(line);
    CHECK(p.has_value());
    CHECK(p->pid == 4242 && p->comm == "we ird) na)me" && p->state == 'S' && p->ppid == 1);
    CHECK(p->utime == 7 && p->stime == 3 && p->priority == 20 && p->nice == -5 && p->threads == 4);
    CHECK(p->startTicks == 123456 && p->vsize == 1048576 && p->rssPages == 256);
    CHECK(!platform::parseProcPidStat("1 (x) S 1 2").has_value());  // truncated
    CHECK(!platform::parseProcPidStat("").has_value());
}

static void testFormat() {
    CHECK(core::formatBytes(0) == "0 B");
    CHECK(core::formatBytes(1536) == "1.50 KiB");
    CHECK(core::formatBytes(5ull << 30) == "5.00 GiB");
    CHECK(core::formatDuration(3661) == "01:01:01");
    CHECK(core::formatDuration(93784) == "1d 02:03:04");
}

static const core::ProcessInfo* find(const core::SystemSnapshot& s, int pid) {
    for (auto& p : s.processes)
        if (p.pid == pid) return &p;
    return nullptr;
}

static void testLiveSampler() {
    platform::LinuxSampler sampler;
    auto s1 = sampler.sample();
    CHECK(s1->first);
    CHECK(s1->started.empty() && s1->exited.empty());
    CHECK(s1->processCount > 0 && s1->processCount == (int)s1->processes.size());
    CHECK(s1->mem.totalKb > 0);
    CHECK(s1->uptimeSeconds > 0);
    CHECK(!s1->cpuCores.empty());

    const auto* self = find(*s1, getpid());
    CHECK(self != nullptr);
    if (self) {
        CHECK(self->ppid == getppid());
        CHECK(self->rssBytes > 0 && self->virtBytes >= self->rssBytes);
        CHECK(self->uid == getuid());
        CHECK(!self->user.empty());
        CHECK(!self->exePath.empty());
        CHECK(!self->cmdline.empty());
        CHECK(self->startEpoch > 1e9);
    }
    CHECK(std::is_sorted(s1->processes.begin(), s1->processes.end(),
                         [](auto& a, auto& b) { return a.pid < b.pid; }));

    // Spawn a CPU-burning child; it must show up as "started", with CPU%, then as "exited".
    pid_t child = fork();
    if (child == 0) {
        execlp("sh", "sh", "-c", "while :; do :; done", (char*)nullptr);
        _exit(127);
    }
    CHECK(child > 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(600));
    auto s2 = sampler.sample();
    CHECK(!s2->first);
    CHECK(std::find(s2->started.begin(), s2->started.end(), child) != s2->started.end());
    CHECK(s2->elapsedSeconds > 0.3);

    std::this_thread::sleep_for(std::chrono::milliseconds(800));
    auto s3 = sampler.sample();
    const auto* c = find(*s3, child);
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->ppid == getpid());
        CHECK(c->cpuPercent > 30.0);   // busy loop on its own core
        CHECK(c->cpuPercent < 150.0);
        CHECK(c->cmdline.find("while") != std::string::npos);
    }
    CHECK(s3->cpuTotal > 0.0);

    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    auto s4 = sampler.sample();
    CHECK(std::find(s4->exited.begin(), s4->exited.end(), child) != s4->exited.end());
    CHECK(find(*s4, child) == nullptr);
}

static void testVanishingProcessesNeverCrash() {
    // Hammer the sampler while short-lived processes come and go.
    platform::LinuxSampler sampler;
    for (int i = 0; i < 30; ++i) {
        pid_t c = fork();
        if (c == 0) _exit(0);
        auto s = sampler.sample();
        CHECK(s->processCount > 0);
        waitpid(c, nullptr, 0);
    }
}


static void testInspectParsers() {
    auto caps = platform::capabilityNames(1ull << 21 | 1ull << 13);
    CHECK(caps.size() == 2 && caps[0] == "cap_net_raw" && caps[1] == "cap_sys_admin");
    CHECK(platform::capabilityNames(0).empty());
    CHECK(platform::capabilityNames(0x1ffffffffffull).size() == 41);
    CHECK(platform::capabilityNames(1ull << 50)[0] == "cap_50");

    const char* status =
        "Name:\tfoo\nUmask:\t0022\nState:\tS (sleeping)\nUid:\t1000\t1001\t1002\t1003\nGid:\t100\t101\t102\t103\n"
        "Groups:\t10 20 30\nVmPeak:\t   2000 kB\nVmSize:\t   1000 kB\nVmRSS:\t    500 kB\nRssAnon:\t 300 kB\n"
        "RssFile:\t 150 kB\nRssShmem:\t 50 kB\nVmSwap:\t 7 kB\nCapInh:\t0000000000000000\n"
        "CapPrm:\t0000000000002000\nCapEff:\t0000000000002000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
        "NoNewPrivs:\t1\nSeccomp:\t2\nTracerPid:\t77\nvoluntary_ctxt_switches:\t12\nnonvoluntary_ctxt_switches:\t3\n";
    core::ProcessDetails d;
    platform::applyStatus(status, d);
    CHECK(d.ruid == 1000 && d.euid == 1001 && d.suid == 1002 && d.fsuid == 1003 && d.egid == 101);
    CHECK(d.groups.size() == 3 && d.groups[2] == 30);
    CHECK(d.vmRssKb == 500 && d.rssAnonKb == 300 && d.vmSwapKb == 7 && d.vmPeakKb == 2000);
    CHECK(d.caps.effective == 0x2000 && d.caps.bounding == 0x1ffffffffffull && d.caps.inheritable == 0);
    CHECK(d.noNewPrivs && d.seccomp == 2 && d.tracerPid == 77);
    CHECK(d.voluntaryCtxt == 12 && d.nonvoluntaryCtxt == 3);

    const char* maps =
        "55d0-55e0 r--p 00000000 08:01 11 /usr/bin/foo\n"
        "7f00-7f10 r--p 00000000 08:01 22 /usr/lib/libc.so.6\n"
        "7f10-7f30 r-xp 00001000 08:01 22 /usr/lib/libc.so.6\n"
        "7f40-7f50 r--p 00000000 08:01 33 /tmp/my lib.so (deleted)\n"
        "7ffc-7fff rw-p 00000000 00:00 0 [stack]\n"
        "7f60-7f70 rw-p 00000000 00:00 0\n";
    auto libs = platform::parseMapsLibraries(maps);
    CHECK(libs.size() == 2);
    CHECK(libs[0].path == "/tmp/my lib.so" && libs[0].deleted && libs[0].mappedBytes == 0x10);
    CHECK(libs[1].path == "/usr/lib/libc.so.6" && libs[1].mappedBytes == 0x30 && !libs[1].deleted);

    auto env = platform::parseEnviron(std::string("A=1\0B=x=y\0NOEQ\0", 15));
    CHECK(env.size() == 3 && env[1].name == "B" && env[1].value == "x=y" && env[2].value.empty());

    int64_t s = 0, h = 0;
    CHECK(platform::parseOpenFilesLimit("Limit  Soft Limit Hard Limit Units\nMax open files            1024                 524288               files\n", s, h));
    CHECK(s == 1024 && h == 524288);
    CHECK(platform::parseOpenFilesLimit("Max open files unlimited unlimited files\n", s, h) && s == INT64_MAX);
    CHECK(!platform::parseOpenFilesLimit("nothing", s, h));

    CHECK(platform::fdModeString(0100002) == "rw");
    CHECK(platform::fdModeString(02000000 | 04000 | 1 | 02000) == "w, append, nonblock, cloexec");
    auto kv = platform::parseKeyValue("pos:\t42\nflags:\t0100002\n");
    CHECK(kv["pos"] == "42" && kv["flags"] == "0100002");
}

static std::atomic<bool> g_stop{false};
static void* namedThread(void*) {
    pthread_setname_np(pthread_self(), "psm-worker");
    while (!g_stop) {
        volatile double x = 0;
        for (int i = 0; i < 100000; ++i) x += i;
    }
    return nullptr;
}

static void testLiveInspector() {
    platform::LinuxInspector insp;
    // --- file descriptors: pipe + deleted file + regular file
    int pfd[2];
    CHECK(pipe(pfd) == 0);
    char tmpl[] = "/tmp/psm-test-XXXXXX";
    int tfd = mkstemp(tmpl);
    CHECK(tfd >= 0);
    unlink(tmpl);
    int nfd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int mfd = memfd_create("psm-test", 0);

    pthread_t th;
    pthread_create(&th, nullptr, namedThread, nullptr);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    unsigned all = core::SecOverview | core::SecThreads | core::SecFds | core::SecLibs | core::SecEnv;
    auto r1 = insp.inspect(getpid(), all);
    CHECK(!r1->exited && r1->errors.empty());
    CHECK(r1->details.ruid == getuid() && r1->details.euid == geteuid());
    CHECK(!r1->details.exe.empty() && !r1->details.cwd.empty() && !r1->details.cmdline.empty());
    CHECK(r1->details.fdCount > 3 && r1->details.fdSoftLimit > 0);
    CHECK(r1->details.vmRssKb > 0);

    bool sawPipe = false, sawDeleted = false, sawDevNull = false, sawMemfd = false;
    for (auto& f : r1->fds) {
        if (f.fd == pfd[0]) sawPipe = f.type == "Pipe" && f.mode == "r";
        if (f.fd == tfd) sawDeleted = f.deleted && f.type == "File" && f.mode.find("rw") == 0;
        if (f.fd == nfd) sawDevNull = f.type == "Device" && f.target == "/dev/null" && f.mode.find("cloexec") != std::string::npos;
    }
    for (auto& f : r1->fds)
        if (f.fd == mfd) sawMemfd = f.type == "Memory file (memfd)" && !f.deleted;
    CHECK(sawPipe && sawDeleted && sawDevNull && sawMemfd);
    CHECK(std::is_sorted(r1->fds.begin(), r1->fds.end(), [](auto& a, auto& b) { return a.fd < b.fd; }));

    bool sawLibc = false;
    for (auto& l : r1->libs) sawLibc |= l.path.find("libc") != std::string::npos && l.mappedBytes > 0;
    CHECK(sawLibc);
    CHECK(!r1->env.empty());

    // --- threads: main + our busy named thread; second call yields CPU %
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    auto r2 = insp.inspect(getpid(), core::SecThreads);
    const core::ThreadInfo* worker = nullptr;
    const core::ThreadInfo* mainT = nullptr;
    for (auto& t : r2->threads) {
        if (t.name == "psm-worker") worker = &t;
        if (t.tid == getpid()) mainT = &t;
    }
    CHECK(worker != nullptr && mainT != nullptr);
    if (worker) {
        CHECK(worker->cpuPercent > 30.0);
        CHECK(worker->policy == "SCHED_OTHER");
        CHECK(!worker->affinity.empty());
        CHECK(worker->startEpoch > 1e9);
    }
    g_stop = true;
    pthread_join(th, nullptr);
    close(pfd[0]); close(pfd[1]); close(tfd); close(nfd); close(mfd);

    // --- other process: environment visible, vanished pid handled
    pid_t child = fork();
    if (child == 0) {
        char* envp[] = {(char*)"PSM_TEST_VAR=hello", nullptr};
        execle("/bin/sleep", "sleep", "30", (char*)nullptr, envp);
        _exit(127);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    auto rc = insp.inspect(child, core::SecOverview | core::SecEnv);
    bool sawVar = false;
    for (auto& e : rc->env) sawVar |= (e.name == "PSM_TEST_VAR" && e.value == "hello");
    CHECK(sawVar);
    CHECK(rc->details.cmdline.find("sleep 30") != std::string::npos);
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    auto gone = insp.inspect(child, all);
    CHECK(gone->exited);
    CHECK(insp.inspect(-1, all)->exited);

    // --- permission-restricted target (init is owned by root; unless we are root, sections must report errors, not crash)
    auto init = insp.inspect(1, all);
    CHECK(!init->exited);
    if (geteuid() != 0) CHECK(init->errors.count(core::SecFds) == 1 && init->errors.count(core::SecEnv) == 1);
}

static void testBadRoot() {
    platform::LinuxSampler sampler("/nonexistent-proc");
    auto s = sampler.sample();
    CHECK(s->processes.empty());
    CHECK(s->mem.totalKb == 0);
}

int main() {
    testProcStat();
    testMemInfo();
    testSmallParsers();
    testPidStat();
    testFormat();
    testLiveSampler();
    testVanishingProcessesNeverCrash();
    testBadRoot();
    testInspectParsers();
    testLiveInspector();
    std::printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
