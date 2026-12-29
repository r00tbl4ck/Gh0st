#include "platform/linux/linux_memory.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <ctime>

#include "platform/linux/procfs.hpp"
#include "platform/linux/sys_parse.hpp"

namespace psm::platform {

namespace {
std::string scopeText(const std::string& root) {
    auto t = readFile(root + "/sys/kernel/yama/ptrace_scope", 16);
    if (!t) return "";
    while (!t->empty() && (t->back() == '\n' || t->back() == ' ')) t->pop_back();
    return *t;
}
}  // namespace

core::ProcessMemoryPtr LinuxMemoryInspector::inspect(int pid) {
    auto out = std::make_shared<core::ProcessMemory>();
    out->pid = pid;
    const std::string dir = root_ + "/" + std::to_string(pid);
    struct stat sb{};
    if (pid <= 0 || ::stat(dir.c_str(), &sb) != 0) {
        out->exited = true;
        return out;
    }
    auto text = readFile(dir + "/smaps", 256u << 20);
    int smapsErr = errno;
    bool fromSmaps = text.has_value();
    if (!text) {
        text = readFile(dir + "/maps", 64u << 20);
        if (!text) {
            const int e = errno ? errno : smapsErr;
            if (::stat(dir.c_str(), &sb) != 0) {
                out->exited = true;
                return out;
            }
            out->error = std::string("cannot read memory map: ") + std::strerror(e);
            if (e == EACCES || e == EPERM) out->error += " (requires the same user, or root / CAP_SYS_PTRACE)";
            return out;
        }
        out->smapsNote = std::string("per-region accounting (RSS, PSS, swap) unavailable: ") + std::strerror(smapsErr);
    }
    ParsedMaps pm = parseMapsOrSmaps(*text);
    out->haveSmaps = fromSmaps && pm.hasAccounting;
    out->regions = std::move(pm.regions);
    for (const auto& r : out->regions) {
        out->mappedKb += r.sizeKb;
        if (r.writable() && r.executable()) ++out->writableExecutable;
        if (out->haveSmaps) {
            out->rssKb += r.rssKb;
            out->pssKb += r.pssKb;
            out->swapKb += r.swapKb;
            out->anonymousKb += r.anonymousKb;
            out->sharedKb += r.sharedCleanKb + r.sharedDirtyKb;
            out->privateKb += r.privateCleanKb + r.privateDirtyKb;
        }
    }
    if (out->regions.empty()) out->smapsNote = "No user-space mappings (kernel thread, or the process is a zombie).";
    return out;
}

core::SystemMemoryPtr LinuxMemoryInspector::system() {
    auto s = std::make_shared<core::SystemMemory>();
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    s->timestamp = double(ts.tv_sec) + double(ts.tv_nsec) / 1e9;
    if (auto t = readFile(root_ + "/meminfo")) s->meminfo = parseMeminfoAll(*t);
    if (auto t = readFile(root_ + "/vmstat", 4u << 20)) s->vmstat = parseVmstatSelected(*t);
    s->ptraceScope = scopeText(root_);
    return s;
}

core::MemoryBytes LinuxMemoryInspector::readBytes(int pid, uint64_t addr, size_t len) {
    core::MemoryBytes r;
    if (len == 0 || len > 65536) {
        r.error = "length must be between 1 and 65536 bytes";
        return r;
    }
    const std::string path = root_ + "/" + std::to_string(pid) + "/mem";
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);   // read-only by construction: there is no write path in this class
    if (fd < 0) {
        const int e = errno;
        if (e == ENOENT || e == ESRCH) r.error = "the process has exited";
        else {
            r.error = std::string("cannot open process memory: ") + std::strerror(e);
            if (e == EACCES || e == EPERM) {
                r.error += " (reading another process's memory needs ptrace access: same user plus a permissive kernel.yama.ptrace_scope, or root / CAP_SYS_PTRACE";
                const std::string sc = scopeText(root_);
                if (!sc.empty()) r.error += "; ptrace_scope is currently " + sc;
                r.error += ")";
            }
        }
        return r;
    }
    r.data.resize(len);
    const ssize_t n = ::pread(fd, r.data.data(), len, off_t(addr));
    const int e = errno;
    ::close(fd);
    if (n <= 0) {
        r.data.clear();
        r.error = (n == 0 || e == EIO || e == EFAULT || e == EINVAL) ? "that address range is not mapped or not readable" : std::string("read failed: ") + std::strerror(e);
        return r;
    }
    r.data.resize(size_t(n));
    r.ok = true;
    return r;
}

}  // namespace psm::platform

namespace psm::core {
std::unique_ptr<IMemoryInspector> createMemoryInspector() { return std::make_unique<platform::LinuxMemoryInspector>(); }
}  // namespace psm::core
