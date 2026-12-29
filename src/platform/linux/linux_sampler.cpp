#include "platform/linux/linux_sampler.hpp"

#include <dirent.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <unordered_set>

namespace psm::platform {

namespace {
bool allDigits(const char* s) {
    if (!*s) return false;
    for (; *s; ++s)
        if (*s < '0' || *s > '9') return false;
    return true;
}
}  // namespace

LinuxSampler::LinuxSampler(std::string procRoot)
    : root_(std::move(procRoot)), hz_(sysconf(_SC_CLK_TCK)), pageSize_(sysconf(_SC_PAGESIZE)) {
    if (hz_ <= 0) hz_ = 100;
    if (pageSize_ <= 0) pageSize_ = 4096;
}

const std::string& LinuxSampler::userName(uid_t uid) {
    auto it = users_.find(uid);
    if (it != users_.end()) return it->second;
    std::string name;
    char buf[2048];
    passwd pw{}, *res = nullptr;
    if (getpwuid_r(uid, &pw, buf, sizeof buf, &res) == 0 && res) name = res->pw_name;
    else name = std::to_string(uid);
    return users_.emplace(uid, std::move(name)).first->second;
}

bool LinuxSampler::readProcess(int pid, core::ProcessInfo& out, double elapsedTicks, bool havePrev) {
    const std::string dir = root_ + "/" + std::to_string(pid);
    auto statText = readFile(dir + "/stat");
    if (!statText) return false;  // vanished or unreadable
    auto st = parseProcPidStat(*statText);
    if (!st) return false;

    struct stat sb{};
    if (::stat(dir.c_str(), &sb) != 0) return false;

    out.pid = pid;
    out.ppid = st->ppid;
    out.uid = sb.st_uid;
    out.state = st->state;
    out.name = st->comm;
    out.user = userName(sb.st_uid);
    out.priority = static_cast<int>(st->priority);
    out.nice = static_cast<int>(st->nice);
    out.threads = static_cast<int>(st->threads);
    out.virtBytes = st->vsize;
    out.rssBytes = static_cast<uint64_t>(std::max(0L, st->rssPages)) * static_cast<uint64_t>(pageSize_);
    out.cpuTicks = st->utime + st->stime;
    out.startEpoch = static_cast<double>(bootTime_) + static_cast<double>(st->startTicks) / static_cast<double>(hz_);

    if (auto sm = readFile(dir + "/statm"))
        if (auto m = parseStatM(*sm)) {
            out.sharedBytes = m->sharedPages * static_cast<uint64_t>(pageSize_);
            out.rssBytes = m->residentPages * static_cast<uint64_t>(pageSize_);
        }

    // Per-process cache: cmdline/exe only re-read when the process is new or its comm changed (exec).
    Known& k = known_[pid];
    bool fresh = k.startTicks != st->startTicks;
    if (fresh || k.comm != st->comm) {
        bool wasFresh = fresh;
        k.startTicks = st->startTicks;
        k.comm = st->comm;
        k.cmdline.clear();
        k.exe.clear();
        k.restricted = false;
        if (auto c = readFile(dir + "/cmdline", 1u << 16)) k.cmdline = cmdlineToString(*c);
        int err = 0;
        if (auto e = readLink(dir + "/exe", &err)) k.exe = *e;
        else k.restricted = (err == EACCES || err == EPERM);
        if (wasFresh) k.cpuTicks = out.cpuTicks;  // no delta on the first sighting
    }
    out.cmdline = k.cmdline;
    out.exePath = k.exe;
    out.metadataRestricted = k.restricted;

    if (havePrev && elapsedTicks > 0 && out.cpuTicks >= k.cpuTicks)
        out.cpuPercent = 100.0 * static_cast<double>(out.cpuTicks - k.cpuTicks) / elapsedTicks;
    k.cpuTicks = out.cpuTicks;
    return true;
}

core::SnapshotPtr LinuxSampler::sample() {
    using clock = std::chrono::steady_clock;
    auto t0 = clock::now();
    auto snap = std::make_shared<core::SystemSnapshot>();
    snap->taken = t0;
    snap->first = first_;

    // ---- CPU ----
    std::optional<CpuSnapshot> cpu;
    if (auto txt = readFile(root_ + "/stat")) cpu = parseProcStat(*txt);
    double elapsedTicks = 0;
    if (cpu) {
        snap->cpuCores.assign(cpu->cores.size(), 0.0);
        if (prevCpu_) {
            snap->cpuTotal = cpuUsagePercent(prevCpu_->total, cpu->total);
            for (size_t i = 0; i < cpu->cores.size() && i < prevCpu_->cores.size(); ++i)
                snap->cpuCores[i] = cpuUsagePercent(prevCpu_->cores[i], cpu->cores[i]);
            size_t n = std::max<size_t>(1, cpu->cores.size());
            uint64_t dt = cpu->total.total() - std::min(cpu->total.total(), prevCpu_->total.total());
            elapsedTicks = static_cast<double>(dt) / static_cast<double>(n);
        }
    }
    if (!first_) snap->elapsedSeconds = std::chrono::duration<double>(t0 - prevTime_).count();

    // ---- memory / load / uptime / fds ----
    if (auto t = readFile(root_ + "/meminfo")) if (auto m = parseMemInfo(*t)) snap->mem = *m;
    if (auto t = readFile(root_ + "/loadavg")) if (auto l = parseLoadAvg(*t)) snap->load = *l;
    if (auto t = readFile(root_ + "/uptime")) if (auto u = parseUptime(*t)) snap->uptimeSeconds = *u;
    if (auto t = readFile(root_ + "/sys/fs/file-nr")) {
        unsigned long long a = 0, b = 0, m = 0;
        if (std::sscanf(t->c_str(), "%llu %llu %llu", &a, &b, &m) == 3) {
            snap->fdAllocated = a - std::min(a, b);
            snap->fdMax = m;
        }
    }

    if (cpu) bootTime_ = cpu->bootTime;  // needed before processes are read (start times)

    // ---- processes ----
    std::unordered_set<int> seen;
    if (DIR* d = ::opendir(root_.c_str())) {
        while (dirent* e = ::readdir(d)) {
            if (!allDigits(e->d_name)) continue;
            int pid = std::atoi(e->d_name);
            core::ProcessInfo pi;
            if (!readProcess(pid, pi, elapsedTicks, !first_)) {
                known_.erase(pid);
                continue;
            }
            seen.insert(pid);
            snap->threadCount += pi.threads;
            snap->processes.push_back(std::move(pi));
        }
        ::closedir(d);
    }
    std::sort(snap->processes.begin(), snap->processes.end(),
              [](const core::ProcessInfo& a, const core::ProcessInfo& b) { return a.pid < b.pid; });
    snap->processCount = static_cast<int>(snap->processes.size());

    // started / exited sets, relative to the previous sample
    if (!first_) {
        for (int pid : prevPids_)
            if (!seen.count(pid)) snap->exited.push_back(pid);
        for (const auto& p : snap->processes)
            if (!prevPids_.count(p.pid)) snap->started.push_back(p.pid);
        std::sort(snap->exited.begin(), snap->exited.end());
    }
    for (auto it = known_.begin(); it != known_.end();)
        it = seen.count(it->first) ? std::next(it) : known_.erase(it);
    prevPids_ = std::move(seen);

    if (cpu) prevCpu_ = cpu;
    prevTime_ = t0;
    first_ = false;
    snap->sampleCostMs = std::chrono::duration<double, std::milli>(clock::now() - t0).count();
    return snap;
}

}  // namespace psm::platform
