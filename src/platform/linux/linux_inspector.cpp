#include "platform/linux/linux_inspector.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace psm::platform {

namespace {

bool allDigits(const char* s) {
    if (!*s) return false;
    for (; *s; ++s)
        if (*s < '0' || *s > '9') return false;
    return true;
}

std::string denied(const char* what, int err) {
    std::string m = std::string(what) + ": " + std::strerror(err);
    if (err == EACCES || err == EPERM)
        m += " (requires the same user, or root / CAP_SYS_PTRACE)";
    return m;
}

bool endsWith(const std::string& s, const char* suf) {
    size_t n = std::strlen(suf);
    return s.size() >= n && s.compare(s.size() - n, n, suf) == 0;
}

std::string typeOf(const std::string& target, const std::string& fdPath) {
    if (target.rfind("socket:", 0) == 0) return "Socket";
    if (target.rfind("pipe:", 0) == 0) return "Pipe";
    if (target.rfind("anon_inode:", 0) == 0) return "Anonymous inode";
    if (target.rfind("/memfd:", 0) == 0) return "Memory file (memfd)";
    struct stat st{};
    if (::stat(fdPath.c_str(), &st) == 0) {
        if (S_ISDIR(st.st_mode)) return "Directory";
        if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) return "Device";
        if (S_ISFIFO(st.st_mode)) return "Pipe";
        if (S_ISSOCK(st.st_mode)) return "Socket";
        if (S_ISREG(st.st_mode)) return "File";
    }
    return (!target.empty() && target[0] == '/') ? "File" : "Other";
}

}  // namespace

LinuxInspector::LinuxInspector(std::string procRoot) : root_(std::move(procRoot)), hz_(sysconf(_SC_CLK_TCK)) {
    if (hz_ <= 0) hz_ = 100;
    if (auto t = readFile(root_ + "/stat"))
        if (auto s = parseProcStat(*t)) bootTime_ = s->bootTime;
}

core::InspectionPtr LinuxInspector::inspect(int pid, unsigned sections) {
    auto out = std::make_shared<core::Inspection>();
    out->pid = pid;
    out->sections = sections;
    const std::string dir = root_ + "/" + std::to_string(pid);
    struct stat sb{};
    if (pid <= 0 || ::stat(dir.c_str(), &sb) != 0) {
        out->exited = true;
        return out;
    }
    if (pid != lastPid_) {
        lastPid_ = pid;
        lastThreadTicks_.clear();
    }
    if (sections & core::SecOverview) overview(dir, *out);
    if (sections & core::SecThreads) threads(dir, *out);
    if (sections & core::SecFds) fds(dir, *out);
    if (sections & core::SecLibs) libs(dir, *out);
    if (sections & core::SecEnv) env(dir, *out);
    // A process that vanished while we were reading is reported as exited, not as errors.
    if (::stat(dir.c_str(), &sb) != 0) {
        out->exited = true;
        out->errors.clear();
    }
    return out;
}

void LinuxInspector::overview(const std::string& dir, core::Inspection& out) {
    auto& d = out.details;
    auto st = readFile(dir + "/status");
    if (!st) {
        out.errors[core::SecOverview] = denied("cannot read status", errno ? errno : EACCES);
        return;
    }
    applyStatus(*st, d);
    int err = 0;
    if (auto e = readLink(dir + "/cwd", &err)) d.cwd = *e;
    if (auto e = readLink(dir + "/exe", &err)) {
        d.exe = *e;
        if (endsWith(d.exe, " (deleted)")) {
            d.exeDeleted = true;
            d.exe.resize(d.exe.size() - 10);
        }
    }
    if (auto c = readFile(dir + "/cmdline", 1u << 16)) d.cmdline = cmdlineToString(*c);
    if (auto l = readFile(dir + "/limits")) parseOpenFilesLimit(*l, d.fdSoftLimit, d.fdHardLimit);
    if (auto cg = readFile(dir + "/cgroup")) {
        size_t eol = cg->find('\n');
        std::string line = cg->substr(0, eol);
        size_t c2 = line.rfind(':');
        d.cgroup = c2 == std::string::npos ? line : line.substr(c2 + 1);
    }
    if (DIR* fd = ::opendir((dir + "/fd").c_str())) {
        int n = 0;
        while (dirent* e = ::readdir(fd))
            if (allDigits(e->d_name)) ++n;
        ::closedir(fd);
        d.fdCount = n;
    }
}

void LinuxInspector::threads(const std::string& dir, core::Inspection& out) {
    DIR* td = ::opendir((dir + "/task").c_str());
    if (!td) {
        out.errors[core::SecThreads] = denied("cannot list threads", errno);
        return;
    }
    auto now = std::chrono::steady_clock::now();
    double elapsedTicks = lastThreadTicks_.empty()
                              ? 0.0
                              : std::chrono::duration<double>(now - lastThreadTime_).count() * double(hz_);
    std::unordered_map<int, uint64_t> cur;
    while (dirent* e = ::readdir(td)) {
        if (!allDigits(e->d_name)) continue;
        int tid = std::atoi(e->d_name);
        const std::string tdir = dir + "/task/" + e->d_name;
        auto stTxt = readFile(tdir + "/stat");
        if (!stTxt) continue;  // thread exited meanwhile
        auto st = parseProcPidStat(*stTxt);
        if (!st) continue;
        core::ThreadInfo t;
        t.tid = tid;
        t.name = st->comm;
        t.state = st->state;
        t.priority = int(st->priority);
        t.nice = int(st->nice);
        t.rtPriority = int(st->rtPriority);
        t.policy = schedPolicyName(st->policy);
        t.lastCpu = int(st->processor);
        t.cpuTicks = st->utime + st->stime;
        t.startEpoch = double(bootTime_) + double(st->startTicks) / double(hz_);
        if (auto s = readFile(tdir + "/status")) {
            auto kv = parseKeyValue(*s);
            if (auto it = kv.find("Cpus_allowed_list"); it != kv.end()) t.affinity = it->second;
        }
        auto prev = lastThreadTicks_.find(tid);
        if (prev != lastThreadTicks_.end() && elapsedTicks > 0 && t.cpuTicks >= prev->second)
            t.cpuPercent = 100.0 * double(t.cpuTicks - prev->second) / elapsedTicks;
        cur[tid] = t.cpuTicks;
        out.threads.push_back(std::move(t));
    }
    ::closedir(td);
    std::sort(out.threads.begin(), out.threads.end(), [](auto& a, auto& b) { return a.tid < b.tid; });
    lastThreadTicks_ = std::move(cur);
    lastThreadTime_ = now;
}

void LinuxInspector::fds(const std::string& dir, core::Inspection& out) {
    DIR* d = ::opendir((dir + "/fd").c_str());
    if (!d) {
        out.errors[core::SecFds] = denied("cannot list file descriptors", errno);
        return;
    }
    while (dirent* e = ::readdir(d)) {
        if (!allDigits(e->d_name)) continue;
        const std::string path = dir + "/fd/" + e->d_name;
        auto tgt = readLink(path);
        if (!tgt) continue;  // closed in the meantime
        core::FdInfo f;
        f.fd = std::atoi(e->d_name);
        f.target = *tgt;
        f.type = typeOf(f.target, path);
        // memfd files are always reported by the kernel as "(deleted)"; that is not an unlinked disk file.
        f.deleted = endsWith(f.target, " (deleted)") && f.type != "Memory file (memfd)";
        if (auto info = readFile(dir + "/fdinfo/" + e->d_name)) {
            auto kv = parseKeyValue(*info);
            if (auto it = kv.find("flags"); it != kv.end()) f.mode = fdModeString(std::strtoul(it->second.c_str(), nullptr, 8));
            if (auto it = kv.find("pos"); it != kv.end()) f.position = std::strtoll(it->second.c_str(), nullptr, 10);
        }
        out.fds.push_back(std::move(f));
    }
    ::closedir(d);
    std::sort(out.fds.begin(), out.fds.end(), [](auto& a, auto& b) { return a.fd < b.fd; });
}

void LinuxInspector::libs(const std::string& dir, core::Inspection& out) {
    auto m = readFile(dir + "/maps", 16u << 20);
    if (!m) {
        out.errors[core::SecLibs] = denied("cannot read memory maps", errno ? errno : EACCES);
        return;
    }
    out.libs = parseMapsLibraries(*m);
}

void LinuxInspector::env(const std::string& dir, core::Inspection& out) {
    auto e = readFile(dir + "/environ", 4u << 20);
    if (!e) {
        out.errors[core::SecEnv] = denied("cannot read environment", errno ? errno : EACCES);
        return;
    }
    out.env = parseEnviron(*e);
    std::sort(out.env.begin(), out.env.end(), [](auto& a, auto& b) { return a.name < b.name; });
}

}  // namespace psm::platform

namespace psm::core {
std::unique_ptr<IProcessInspector> createProcessInspector() {
    return std::make_unique<platform::LinuxInspector>();
}
}  // namespace psm::core
