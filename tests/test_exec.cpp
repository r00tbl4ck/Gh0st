// Exec tracing: connector message decoding on synthetic buffers, timeline integration, and a live trace when the
// process has CAP_NET_ADMIN (otherwise the live part prints SKIPPED and says how to run it).
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

#include "core/exectrace.hpp"
#include "core/timeline.hpp"
#include "platform/linux/exec_parse.hpp"

static int g_fail = 0, g_n = 0, g_skip = 0;
#define CHECK(c) do { ++g_n; if (!(c)) { ++g_fail; std::printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
using namespace psm;

// Builds one kernel-style message: nlmsghdr + cn_msg + proc_event.
static std::vector<uint8_t> msg(const proc_event& ev, size_t evLen = sizeof(proc_event), unsigned idx = CN_IDX_PROC, unsigned val = CN_VAL_PROC) {
    const size_t payload = sizeof(cn_msg) + evLen;
    std::vector<uint8_t> b(NLMSG_ALIGN(NLMSG_LENGTH(payload)), 0);
    auto* nh = reinterpret_cast<nlmsghdr*>(b.data());
    nh->nlmsg_len = NLMSG_LENGTH(payload);
    nh->nlmsg_type = NLMSG_DONE;
    auto* cm = reinterpret_cast<cn_msg*>(NLMSG_DATA(nh));
    cm->id.idx = idx;
    cm->id.val = val;
    cm->len = uint16_t(evLen);
    std::memcpy(cm->data, &ev, evLen);
    return b;
}
static proc_event execEv(int tgid) {
    proc_event e{};
    e.what = PROC_EVENT_EXEC;
    e.event_data.exec.process_pid = tgid;
    e.event_data.exec.process_tgid = tgid;
    return e;
}
static proc_event exitEv(int pid, int tgid, unsigned code) {
    proc_event e{};
    e.what = PROC_EVENT_EXIT;
    e.event_data.exit.process_pid = pid;
    e.event_data.exit.process_tgid = tgid;
    e.event_data.exit.exit_code = code;
    e.event_data.exit.parent_tgid = 1;
    return e;
}

static void testParser() {
    std::printf("connector decoding..\n");
    auto a = msg(execEv(4242));
    auto r = platform::parseConnectorBuffer(a.data(), a.size(), 100.0);
    CHECK(r.size() == 1 && r[0].kind == core::ExecEvent::Kind::Exec && r[0].pid == 4242 && r[0].time == 100.0);

    auto x = msg(exitEv(77, 77, 3 << 8));
    r = platform::parseConnectorBuffer(x.data(), x.size(), 1);
    CHECK(r.size() == 1 && r[0].kind == core::ExecEvent::Kind::Exit && r[0].exitCode == 3 && !r[0].signalled && r[0].ppid == 1);
    auto sg = msg(exitEv(78, 78, 9));
    r = platform::parseConnectorBuffer(sg.data(), sg.size(), 1);
    CHECK(r.size() == 1 && r[0].signalled && r[0].exitCode == 9);

    auto thread = msg(exitEv(501, 500, 0));     // a thread (not the leader) exiting is not a process exit
    CHECK(platform::parseConnectorBuffer(thread.data(), thread.size(), 1).empty());
    proc_event fork{};
    fork.what = PROC_EVENT_FORK;
    auto f = msg(fork);
    CHECK(platform::parseConnectorBuffer(f.data(), f.size(), 1).empty());

    // several messages in one datagram
    std::vector<uint8_t> multi = a;
    multi.insert(multi.end(), x.begin(), x.end());
    multi.insert(multi.end(), thread.begin(), thread.end());
    CHECK(platform::parseConnectorBuffer(multi.data(), multi.size(), 1).size() == 2);

    // wrong connector id, truncations at every length, and random mutations: never crash, never read past the end
    auto wrong = msg(execEv(5), sizeof(proc_event), CN_IDX_PROC + 1, CN_VAL_PROC);
    CHECK(platform::parseConnectorBuffer(wrong.data(), wrong.size(), 1).empty());
    for (size_t n = 0; n < a.size(); ++n) {
        std::vector<uint8_t> cut(a.begin(), a.begin() + long(n));   // exact-size allocation: ASAN-style over-reads would be visible
        auto rr = platform::parseConnectorBuffer(cut.data(), cut.size(), 1);
        CHECK(rr.empty());
    }
    unsigned seed = 12345;
    int accepted = 0;
    for (int i = 0; i < 5000; ++i) {
        std::vector<uint8_t> m = (i & 1) ? a : x;
        for (int k = 0; k < 3; ++k) {
            seed = seed * 1103515245u + 12345u;
            m[seed % m.size()] = uint8_t(seed >> 16);
        }
        accepted += int(platform::parseConnectorBuffer(m.data(), m.size(), 1).size());
    }
    CHECK(accepted >= 0);
    // a shorter-than-ours kernel event body (older kernels) must not read garbage
    auto shortMsg = msg(execEv(9), sizeof(proc_event) - sizeof(proc_event::event_data) + 4);
    CHECK(platform::parseConnectorBuffer(shortMsg.data(), shortMsg.size(), 1).empty());
}

static void testTimeline() {
    std::printf("timeline integration..\n");
    core::TimelineBuilder tb;
    core::SystemSnapshot s0;
    core::ProcessInfo init;
    init.pid = 1;
    init.name = "systemd";
    s0.processes.push_back(init);
    tb.feed(s0, 1000);   // baseline

    core::ExecEvent ex;
    ex.pid = 900;
    ex.time = 1001;
    ex.comm = "curl";
    ex.cmdline = "curl -s http://x";
    ex.user = "dwayne";
    ex.ppid = 1;
    ex.parentComm = "bash";
    ex.exe = "/usr/bin/curl";
    core::ExecEvent gone;
    gone.pid = 901;
    gone.time = 1001.1;
    gone.gone = true;
    core::ExecEvent tmp = ex;
    tmp.pid = 902;
    tmp.exe = "/tmp/payload";
    tmp.comm = "payload";
    core::ExecEvent exit1;
    exit1.kind = core::ExecEvent::Kind::Exit;
    exit1.pid = 900;
    exit1.time = 1001.4;
    exit1.exitCode = 0;
    auto ev = tb.feed({ex, gone, tmp, exit1});
    CHECK(ev.size() == 4);
    CHECK(ev[0].kind == "exec" && ev[0].title == "curl (pid 900)" && ev[0].detail.find("dwayne") != std::string::npos && ev[0].detail.find("bash") != std::string::npos);
    CHECK(ev[1].detail.find("very short-lived") != std::string::npos);
    CHECK(ev[2].severity == core::Severity::Notable && ev[2].detail.find("/tmp/payload") != std::string::npos);
    CHECK(ev[3].kind == "exited" && ev[3].detail.find("exit code 0") != std::string::npos && ev[3].detail.find("ran for 400 ms") != std::string::npos);

    // the next snapshot sees pid 900 appear/disappear in a diff only if it is still there: here 902 survives, 900 is gone
    core::SystemSnapshot s1 = s0;
    core::ProcessInfo p;
    p.pid = 902;
    p.name = "payload";
    p.startEpoch = 1001;
    s1.processes.push_back(p);
    auto d = tb.feed(s1, 1002);
    CHECK(d.empty());                      // 902 was already reported by the trace: no duplicate "started"
    core::SystemSnapshot s2 = s0;          // 902 vanishes without the trace having seen its exit
    d = tb.feed(s2, 1003);
    CHECK(d.size() == 1 && d[0].kind == "exited");   // the snapshot diff still reports exits the trace missed

    // a process the trace never saw still appears through the diff
    core::ProcessInfo q;
    q.pid = 950;
    q.name = "late";
    q.startEpoch = 1003;
    core::SystemSnapshot s3 = s0;
    s3.processes.push_back(q);
    d = tb.feed(s3, 1004);
    CHECK(d.size() == 1 && d[0].kind == "started");
}

static void testLive() {
    std::printf("live exec trace..\n");
    auto tr = core::createExecTracer();
    std::string err;
    if (!tr->start(err)) {
        std::printf("  SKIPPED: %s\n  (to run it: sudo ./build/psm_exec_tests)\n", err.substr(0, err.find('\n')).c_str());
        ++g_skip;
        return;
    }
    pid_t c = fork();
    if (c == 0) {
        execl("/bin/sh", "sh", "-c", "exit 7", (char*)nullptr);
        _exit(127);
    }
    int st = 0;
    waitpid(c, &st, 0);
    bool sawExec = false, sawExit = false;
    for (int i = 0; i < 20 && !(sawExec && sawExit); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        for (auto& e : tr->poll()) {
            if (e.pid != c) continue;
            if (e.kind == core::ExecEvent::Kind::Exec) sawExec = true;
            else if (e.exitCode == 7) sawExit = true;
        }
    }
    CHECK(sawExec);    // a process that lived for microseconds is still seen
    CHECK(sawExit);
    CHECK(tr->running());
    tr->stop();
    CHECK(!tr->running());
}

int main() {
    testParser();
    testTimeline();
    testLive();
    std::printf("%d checks, %d failed, %d skipped\n", g_n, g_fail, g_skip);
    return g_fail ? 1 : 0;
}
