#include "platform/linux/linux_disk.hpp"

#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

#include "platform/linux/procfs.hpp"
#include "platform/linux/sys_parse.hpp"

namespace psm::platform {

namespace {
std::string readTrim(const std::string& p) {
    auto t = readFile(p, 4096);
    if (!t) return "";
    while (!t->empty() && (t->back() == '\n' || t->back() == ' ' || t->back() == '\0')) t->pop_back();
    size_t a = t->find_first_not_of(' ');
    return a == std::string::npos ? "" : t->substr(a);
}
bool allDigits(const char* s) {
    if (!*s) return false;
    for (; *s; ++s)
        if (*s < '0' || *s > '9') return false;
    return true;
}
bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
}  // namespace

LinuxDiskSampler::LinuxDiskSampler(std::string procRoot, std::string sysRoot) : proc_(std::move(procRoot)), sys_(std::move(sysRoot)) {}

core::DiskSnapshotPtr LinuxDiskSampler::sample(unsigned parts) {
    const auto t0 = std::chrono::steady_clock::now();
    auto out = std::make_shared<core::DiskSnapshot>();
    out->parts = parts;
    if (parts & core::DiskDevices) sampleDevices(*out);
    if (parts & core::DiskFilesystems) sampleFilesystems(*out);
    if (parts & core::DiskProcesses) sampleProcesses(*out);
    out->sampleCostMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return out;
}

LinuxDiskSampler::Static LinuxDiskSampler::staticInfo(const std::string& name) {
    if (auto it = statics_.find(name); it != statics_.end()) return it->second;
    Static s;
    const std::string dir = sys_ + "/class/block/" + name;
    struct stat sb{};
    const bool exists = ::stat(dir.c_str(), &sb) == 0;
    const bool partition = exists && ::stat((dir + "/partition").c_str(), &sb) == 0;
    s.kind = partition ? "Partition" : "Disk";
    if (exists) {
        s.size = std::strtoull(readTrim(dir + "/size").c_str(), nullptr, 10) * 512ull;
        char link[1024];
        if (partition) {
            const ssize_t n = ::readlink(dir.c_str(), link, sizeof link - 1);   // ../../devices/.../block/sda/sda1
            if (n > 0) {
                std::string l(link, size_t(n));
                const size_t last = l.rfind('/');
                if (last != std::string::npos && last > 0) {
                    const size_t prev = l.rfind('/', last - 1);
                    s.parent = l.substr(prev == std::string::npos ? 0 : prev + 1, last - (prev == std::string::npos ? 0 : prev + 1));
                }
            }
        }
        const std::string base = partition && !s.parent.empty() ? sys_ + "/class/block/" + s.parent : dir;
        s.rotational = readTrim(base + "/queue/rotational") == "1";
        s.removable = readTrim(base + "/removable") == "1";
        s.model = readTrim(base + "/device/model");
        s.scheduler = activeScheduler(readTrim(base + "/queue/scheduler"));
    }
    if (startsWith(name, "loop")) { s.type = "Loop device"; s.kind = "Virtual"; }
    else if (startsWith(name, "ram")) { s.type = "RAM disk"; s.kind = "Virtual"; }
    else if (startsWith(name, "zram")) { s.type = "zram (compressed RAM)"; s.kind = "Virtual"; }
    else if (startsWith(name, "dm-")) { s.type = "Device-mapper (LVM / encryption)"; s.kind = "Virtual"; }
    else if (startsWith(name, "md")) { s.type = "Software RAID"; s.kind = "Virtual"; }
    else if (startsWith(name, "nbd")) { s.type = "Network block device"; s.kind = "Virtual"; }
    else if (startsWith(name, "sr")) s.type = "Optical drive";
    else if (startsWith(name, "nvme")) s.type = "NVMe SSD";
    else s.type = s.rotational ? "HDD" : "SSD";
    if (s.removable && s.kind != "Virtual" && s.type != "Optical drive") s.type += " (removable)";
    statics_[name] = s;
    return s;
}

void LinuxDiskSampler::sampleDevices(core::DiskSnapshot& out) {
    const auto now = std::chrono::steady_clock::now();
    const double dt = haveDev_ ? std::chrono::duration<double>(now - prevDevTime_).count() : 0.0;
    out.first = !haveDev_;
    out.intervalSec = dt;
    auto txt = readFile(proc_ + "/diskstats");
    if (!txt) {
        out.warnings.push_back("cannot read " + proc_ + "/diskstats: " + std::strerror(errno));
        return;
    }
    std::unordered_map<std::string, PrevDev> cur;
    for (const auto& e : parseDiskstats(*txt)) {
        core::DiskDevice d;
        d.name = e.name;
        d.major = e.major;
        d.minor = e.minor;
        const Static st = staticInfo(e.name);
        d.kind = st.kind; d.parent = st.parent; d.type = st.type; d.model = st.model; d.scheduler = st.scheduler;
        d.sizeBytes = st.size; d.rotational = st.rotational; d.removable = st.removable;
        d.readsDone = e.readsDone; d.writesDone = e.writesDone;
        d.readBytes = e.sectorsRead * 512ull; d.writeBytes = e.sectorsWritten * 512ull;   // diskstats sectors are always 512 bytes
        d.readMs = e.readMs; d.writeMs = e.writeMs; d.ioMs = e.ioMs; d.inFlight = e.inFlight;
        auto p = prevDev_.find(e.name);
        if (p != prevDev_.end() && dt > 0 && e.readsDone >= p->second.rd && e.writesDone >= p->second.wr && e.ioMs >= p->second.io) {
            const PrevDev& q = p->second;
            d.readBps = double(e.sectorsRead - q.rs) * 512.0 / dt;
            d.writeBps = double(e.sectorsWritten - q.ws) * 512.0 / dt;
            d.readIops = double(e.readsDone - q.rd) / dt;
            d.writeIops = double(e.writesDone - q.wr) / dt;
            d.utilPercent = std::min(100.0, double(e.ioMs - q.io) / (dt * 10.0));   // ms busy / (dt s * 1000 ms) * 100
            if (e.readsDone > q.rd) d.readLatencyMs = double(e.readMs - q.rms) / double(e.readsDone - q.rd);
            if (e.writesDone > q.wr) d.writeLatencyMs = double(e.writeMs - q.wms) / double(e.writesDone - q.wr);
        }
        cur[e.name] = {e.readsDone, e.writesDone, e.sectorsRead, e.sectorsWritten, e.readMs, e.writeMs, e.ioMs};
        out.devices.push_back(std::move(d));
    }
    prevDev_ = std::move(cur);
    prevDevTime_ = now;
    haveDev_ = true;
}

void LinuxDiskSampler::sampleFilesystems(core::DiskSnapshot& out) {
    auto txt = readFile(proc_ + "/self/mountinfo", 4u << 20);
    if (!txt) {
        out.warnings.push_back("cannot read " + proc_ + "/self/mountinfo: " + std::strerror(errno));
        return;
    }
    out.filesystems = parseMountinfo(*txt);
    for (auto& fs : out.filesystems) {
        if (fs.pseudo) continue;
        if (fs.network) {
            fs.usageError = "not queried: a network filesystem can block for a long time when its server is unreachable";
            continue;
        }
        struct statvfs v{};
        if (::statvfs(fs.mountPoint.c_str(), &v) != 0) {
            fs.usageError = std::strerror(errno);
            continue;
        }
        fs.haveUsage = true;
        fs.totalBytes = uint64_t(v.f_blocks) * v.f_frsize;
        fs.freeBytes = uint64_t(v.f_bfree) * v.f_frsize;
        fs.availBytes = uint64_t(v.f_bavail) * v.f_frsize;
        fs.inodes = v.f_files;
        fs.inodesFree = v.f_ffree;
    }
}

void LinuxDiskSampler::sampleProcesses(core::DiskSnapshot& out) {
    const auto now = std::chrono::steady_clock::now();
    const double dt = haveProc_ ? std::chrono::duration<double>(now - prevProcTime_).count() : 0.0;
    out.processRatesValid = haveProc_;
    DIR* d = ::opendir(proc_.c_str());
    if (!d) {
        out.warnings.push_back("cannot list " + proc_);
        return;
    }
    std::unordered_map<int, PrevProc> cur;
    while (dirent* e = ::readdir(d)) {
        if (!allDigits(e->d_name)) continue;
        const int pid = std::atoi(e->d_name);
        const std::string dir = proc_ + "/" + e->d_name;
        auto io = readFile(dir + "/io", 4096);
        if (!io) {
            if (errno == EACCES || errno == EPERM) ++out.processesDenied;
            continue;
        }
        ++out.processesScanned;
        uint64_t rb = 0, wb = 0;
        for (const auto& kv : parseKeyValue(*io)) {
            if (kv.first == "read_bytes") rb = std::strtoull(kv.second.c_str(), nullptr, 10);
            else if (kv.first == "write_bytes") wb = std::strtoull(kv.second.c_str(), nullptr, 10);
        }
        cur[pid] = {rb, wb};
        core::ProcessIo p;
        p.pid = pid;
        p.readBytes = rb;
        p.writeBytes = wb;
        auto prev = prevProc_.find(pid);
        if (prev != prevProc_.end() && dt > 0) {
            if (rb >= prev->second.rb) p.readBps = double(rb - prev->second.rb) / dt;
            if (wb >= prev->second.wb) p.writeBps = double(wb - prev->second.wb) / dt;
        }
        if (rb + wb == 0) continue;   // never touched storage: not interesting
        p.name = readTrim(dir + "/comm");
        out.processes.push_back(std::move(p));
    }
    ::closedir(d);
    std::sort(out.processes.begin(), out.processes.end(), [](auto& a, auto& b) { return a.pid < b.pid; });
    prevProc_ = std::move(cur);
    prevProcTime_ = now;
    haveProc_ = true;
}

}  // namespace psm::platform

namespace psm::core {
std::unique_ptr<IDiskSampler> createDiskSampler() { return std::make_unique<platform::LinuxDiskSampler>(); }
}  // namespace psm::core
