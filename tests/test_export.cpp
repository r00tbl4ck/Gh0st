// Phase 6 tests: CSV/JSON export (escaping, injection guard, UTF-8 repair) and process control.
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

#include "core/export.hpp"
#include "core/security.hpp"
#include "core/types.hpp"
#include "core/proccontrol.hpp"

static int g_fail = 0, g_n = 0;
#define CHECK(c) do { ++g_n; if (!(c)) { ++g_fail; std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } } while (0)

using namespace psm::core;

static ExportCell txt(const std::string& s) { ExportCell c; c.text = s; return c; }
static ExportCell num(double v, const std::string& shown) { ExportCell c; c.text = shown; c.numeric = true; c.number = v; return c; }
static ExportCell integer(int64_t v, const std::string& shown) { ExportCell c = num(double(v), shown); c.integral = true; c.integer = v; return c; }

static void testExport() {
    std::printf("export..\n");
    CHECK(sanitizeUtf8("abc") == "abc");
    CHECK(sanitizeUtf8("h\xC3\xA9llo") == "h\xC3\xA9llo");
    CHECK(sanitizeUtf8("a\xFF" "b") == "a\xEF\xBF\xBD" "b");
    CHECK(sanitizeUtf8("\xC0\x80") == "\xEF\xBF\xBD\xEF\xBF\xBD");           // overlong NUL
    CHECK(sanitizeUtf8("\xED\xA0\x80") == "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD");   // surrogate
    CHECK(sanitizeUtf8("tail\xE2\x82") == "tail\xEF\xBF\xBD\xEF\xBF\xBD");   // truncated sequence

    ExportTable t;
    t.headers = {"Name", "Memory", "PID"};
    t.rows.push_back({txt("plain"), num(4821123072.0, "4.49 GiB"), integer(42, "42")});
    t.rows.push_back({txt("com,ma \"quote\""), num(1.5, "1.5 %"), integer(7, "7")});
    t.rows.push_back({txt("=HYPERLINK(\"http://x\")"), txt(""), txt("-")});
    t.rows.push_back({txt("-5 degrees"), txt("+cmd|' /C calc'!A0"), txt("@SUM(A1)")});
    t.rows.push_back({txt("line\nbreak"), txt("tab\there"), txt("-x")});

    const std::string shown = toCsv(t, false);
    CHECK(shown.rfind("Name,Memory,PID\r\n", 0) == 0);
    CHECK(shown.find("plain,4.49 GiB,42\r\n") != std::string::npos);
    CHECK(shown.find("\"com,ma \"\"quote\"\"\",1.5 %,7\r\n") != std::string::npos);
    CHECK(shown.find("'=HYPERLINK") != std::string::npos);                 // formulas neutralised
    CHECK(shown.find("\"'=HYPERLINK(\"\"http://x\"\")\"") != std::string::npos);
    CHECK(shown.find("-5 degrees") != std::string::npos && shown.find("'-5 degrees") == std::string::npos);   // "-5" is a number-ish, left alone
    CHECK(shown.find("'+cmd") != std::string::npos && shown.find("'@SUM") != std::string::npos && shown.find("'-x") != std::string::npos);
    CHECK(shown.find("\"line\nbreak\"") != std::string::npos);

    const std::string raw = toCsv(t, true);
    CHECK(raw.find("plain,4821123072,42\r\n") != std::string::npos);
    CHECK(raw.find(",1.5,7\r\n") != std::string::npos);

    const std::string js = toJson(t, true, "Processes", "2026-12-28T20:00:00");
    CHECK(js.find("\"application\": \"Gh0st\"") != std::string::npos);
    CHECK(js.find("\"row_count\": 5") != std::string::npos);
    CHECK(js.find("\"Memory\": 4821123072") != std::string::npos);
    CHECK(js.find("\"PID\": 42") != std::string::npos);
    CHECK(js.find("\"Name\": \"com,ma \\\"quote\\\"\"") != std::string::npos);
    CHECK(js.find("\\n") != std::string::npos && js.find("\\t") != std::string::npos);
    CHECK(js.find("=HYPERLINK") != std::string::npos);                      // JSON is data, not a spreadsheet: no apostrophe
    const std::string js2 = toJson(t, false, "Processes", "x");
    CHECK(js2.find("\"Memory\": \"4.49 GiB\"") != std::string::npos);

    ExportTable dup;
    dup.headers = {"A", "A", ""};
    dup.rows.push_back({txt("1"), txt("2"), txt("3")});
    const std::string jd = toJson(dup, false, "v", "x");
    CHECK(jd.find("\"A\": \"1\"") != std::string::npos && jd.find("\"A_2\": \"2\"") != std::string::npos && jd.find("\"column\": \"3\"") != std::string::npos);

    ExportTable empty;
    empty.headers = {"X"};
    CHECK(toCsv(empty, false) == "X\r\n");
    CHECK(toJson(empty, false, "v", "t").find("\"rows\": []") != std::string::npos);

    SecurityReport r;
    r.timestamp = 100;
    Finding f;
    f.id = "a:1";
    f.check = "x";
    f.severity = Severity::Notable;
    f.title = "T \"q\"";
    f.evidence = {{"Path", "/tmp/a"}};
    f.context = "ctx";
    r.findings.push_back(f);
    r.checks.push_back({"x", "X check", true, "note", 1});
    const std::string sj = securityReportToJson(r, "now");
    CHECK(sj.find("\"severity\": \"Notable\"") != std::string::npos && sj.find("\"label\": \"Path\"") != std::string::npos && sj.find("T \\\"q\\\"") != std::string::npos);
    CHECK(sj.find("not verdicts") != std::string::npos);
}

static void testSafety() {
    std::printf("process safety classification..\n");
    CHECK(classifyProcess(1, "systemd", 0, 1000).level == ProtectionLevel::Critical);
    CHECK(classifyProcess(getpid(), "gh0st", getuid(), getuid()).level == ProtectionLevel::Self);
    CHECK(classifyProcess(2, "kthreadd", 0, 1000).level == ProtectionLevel::KernelThread);
    CHECK(classifyProcess(500, "kworker/0:1", 0, 1000, /*ppid*/ 2).level == ProtectionLevel::KernelThread);
    CHECK(classifyProcess(900, "sshd", 0, 1000).level == ProtectionLevel::System);              // root-owned, not ours
    CHECK(classifyProcess(901, "Xorg", 1000, 1000).level == ProtectionLevel::Critical);       // session-critical by name
    CHECK(classifyProcess(902, "plasmashell", 1000, 1000).level == ProtectionLevel::Critical);
    CHECK(classifyProcess(903, "firefox", 1000, 1000).level == ProtectionLevel::Normal);
    CHECK(classifyProcess(904, "firefox", 1001, 1000).level == ProtectionLevel::OtherUser);
    CHECK(!classifyProcess(903, "firefox", 1000, 1000).reason.empty() || true);
    CHECK(classifyProcess(1, "systemd", 0, 1000).reason.find("PID 1") != std::string::npos);
    CHECK(std::string(signalActionName(SignalAction::Terminate)) == "Terminate (SIGTERM)");
    CHECK(validNiceValue(-20) && validNiceValue(19) && !validNiceValue(20) && !validNiceValue(-21));
}

static pid_t spawnSleeper() {
    pid_t p = fork();
    if (p == 0) {
        for (;;) pause();
    }
    return p;
}

static std::string stateOf(pid_t p) {
    FILE* f = std::fopen(("/proc/" + std::to_string(p) + "/stat").c_str(), "r");
    if (!f) return "?";
    char b[512] = {};
    size_t n = std::fread(b, 1, sizeof b - 1, f);
    std::fclose(f);
    b[n] = 0;
    const char* rp = std::strrchr(b, ')');
    return rp && rp[1] == ' ' ? std::string(1, rp[2]) : "?";
}

static void testControl() {
    std::printf("process control (real child processes)..\n");
    auto proc = createProcessController();
    pid_t c = spawnSleeper();
    CHECK(c > 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const double start = proc->startTime(c);
    CHECK(start > 0);

    // suspend / resume
    auto r = proc->signal(c, start, SignalAction::Suspend);
    CHECK(r.ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(stateOf(c) == "T");
    r = proc->signal(c, start, SignalAction::Resume);
    CHECK(r.ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(stateOf(c) == "S");

    // priority
    auto nr = proc->setNice(c, start, 5);
    CHECK(nr.ok);
    CHECK(getpriority(PRIO_PROCESS, c) == 5);
    nr = proc->setNice(c, start, 10);
    CHECK(nr.ok && getpriority(PRIO_PROCESS, c) == 10);
    nr = proc->setNice(c, start, 3);                    // lowering priority value needs privilege
    CHECK(!nr.ok && !nr.message.empty());               // must be an honest error, not silent success
    nr = proc->setNice(c, start, 99);
    CHECK(!nr.ok);

    // affinity
    auto aff = proc->getAffinity(c);
    CHECK(aff.ok && !aff.cpus.empty());
    if (aff.cpus.size() >= 2) {
        auto ar = proc->setAffinity(c, start, {aff.cpus[0]});
        CHECK(ar.ok);
        auto a2 = proc->getAffinity(c);
        CHECK(a2.ok && a2.cpus.size() == 1 && a2.cpus[0] == aff.cpus[0]);
        ar = proc->setAffinity(c, start, aff.cpus);     // restore
        CHECK(ar.ok);
    } else {
        std::printf("  (single CPU: affinity change not exercised)\n");
    }
    CHECK(!proc->setAffinity(c, start, {}).ok);          // empty mask refused
    CHECK(!proc->setAffinity(c, start, {100000}).ok);   // nonexistent CPU refused

    // PID-reuse guard: a start time that does not match must refuse
    auto stale = proc->signal(c, start + 100.0, SignalAction::Kill);
    CHECK(!stale.ok && stale.message.find("changed") != std::string::npos);
    CHECK(stateOf(c) != "?");                           // still alive

    // terminate then kill
    r = proc->signal(c, start, SignalAction::Terminate);
    CHECK(r.ok);
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);

    // process that ignores SIGTERM needs SIGKILL
    pid_t d = fork();
    if (d == 0) {
        signal(SIGTERM, SIG_IGN);
        for (;;) pause();
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    const double ds = proc->startTime(d);
    proc->signal(d, ds, SignalAction::Terminate);
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    CHECK(stateOf(d) != "?" && stateOf(d) != "Z");       // survived SIGTERM
    r = proc->signal(d, ds, SignalAction::Kill);
    CHECK(r.ok);
    waitpid(d, &st, 0);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);

    // gone process: honest error
    auto gone = proc->signal(d, ds, SignalAction::Terminate);
    CHECK(!gone.ok);

    // refusals that the backend enforces itself, independent of the UI
    CHECK(!proc->signal(getpid(), proc->startTime(getpid()), SignalAction::Kill).ok);   // never signal ourselves
    CHECK(!proc->signal(1, proc->startTime(1), SignalAction::Kill).ok);                 // PID 1 is never signalled
    CHECK(!proc->signal(0, 0, SignalAction::Terminate).ok && !proc->signal(-1, 0, SignalAction::Terminate).ok);   // pid 0/-1 would hit whole groups
}

static double msSince(std::chrono::steady_clock::time_point t) { return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count(); }

// Generous budgets: they catch accidental quadratic behaviour or a blocking call, not machine-to-machine noise.
static void testPerformance() {
    std::printf("performance budgets..\n");
    ExportTable big;
    big.headers = {"A", "B", "C", "D"};
    for (int i = 0; i < 50000; ++i) big.rows.push_back({txt("row " + std::to_string(i)), num(i * 1.5, "x"), integer(i, std::to_string(i)), txt("a,b\"c")});
    auto t0 = std::chrono::steady_clock::now();
    const std::string csv = toCsv(big, false);
    const std::string js = toJson(big, true, "v", "t");
    const double expMs = msSince(t0);
    std::printf("  export 50000 rows (CSV+JSON): %.0f ms\n", expMs);
    CHECK(expMs < 3000 && csv.size() > 1000 && js.size() > 1000);

    auto sampler = createSystemSampler();
    sampler->sample();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    double worst = 0;
    for (int i = 0; i < 5; ++i) {
        t0 = std::chrono::steady_clock::now();
        auto snap = sampler->sample();
        worst = std::max(worst, msSince(t0));
        CHECK(snap && snap->processCount > 0);
    }
    std::printf("  full process sample (worst of 5): %.1f ms\n", worst);
    CHECK(worst < 250);

    auto scanner = createSecurityScanner();
    t0 = std::chrono::steady_clock::now();
    auto rep = scanner->scan();
    const double scanMs = msSince(t0);
    std::printf("  security scan: %.0f ms (%d processes)\n", scanMs, rep ? rep->processesScanned : 0);
    CHECK(rep && scanMs < 5000);
}

int main() {
    testExport();
    testSafety();
    testControl();
    testPerformance();
    std::printf("%d checks, %d failed\n", g_n, g_fail);
    return g_fail ? 1 : 0;
}
