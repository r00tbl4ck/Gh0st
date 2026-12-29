#pragma once
// On-demand, per-process deep inspection (details, threads, fds, libraries, environment).
// Unlike SystemSnapshot this is only collected for the process the user is looking at.
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

enum InspectSection : unsigned {
    SecOverview = 1,
    SecThreads = 2,
    SecFds = 4,
    SecLibs = 8,
    SecEnv = 16,
};

struct Capabilities {
    uint64_t inheritable = 0, permitted = 0, effective = 0, bounding = 0, ambient = 0;
};

struct ProcessDetails {
    std::string cwd, exe, cmdline, cgroup;
    bool exeDeleted = false;
    unsigned ruid = 0, euid = 0, suid = 0, fsuid = 0;
    unsigned rgid = 0, egid = 0, sgid = 0, fsgid = 0;
    std::vector<unsigned> groups;
    Capabilities caps;
    bool noNewPrivs = false;
    int seccomp = 0;  // 0 off, 1 strict, 2 filter
    int tracerPid = 0;
    uint64_t vmPeakKb = 0, vmSizeKb = 0, vmRssKb = 0, rssAnonKb = 0, rssFileKb = 0, rssShmemKb = 0;
    uint64_t vmDataKb = 0, vmStkKb = 0, vmExeKb = 0, vmLibKb = 0, vmSwapKb = 0;
    uint64_t voluntaryCtxt = 0, nonvoluntaryCtxt = 0;
    int fdCount = -1;                  // -1: unknown (permission)
    int64_t fdSoftLimit = -1;          // -1 unknown, INT64_MAX unlimited
    int64_t fdHardLimit = -1;
};

struct ThreadInfo {
    int tid = 0;
    std::string name;
    char state = '?';
    double cpuPercent = 0;       // 100 == one core
    uint64_t cpuTicks = 0;
    int priority = 0, nice = 0, rtPriority = 0;
    std::string policy;          // SCHED_OTHER, SCHED_FIFO, ...
    std::string affinity;        // e.g. "0-15"
    int lastCpu = -1;
    double startEpoch = 0;
};

struct FdInfo {
    int fd = 0;
    std::string target;          // readlink result, e.g. "/home/x/f", "socket:[123]", "pipe:[9]"
    std::string type;            // File, Directory, Socket, Pipe, Device, Anonymous inode, Other
    std::string mode;            // "r", "w", "rw" + ", append, nonblock, cloexec"
    bool deleted = false;        // file unlinked but still held open
    int64_t position = -1;
};

struct LibInfo {
    std::string path;
    uint64_t mappedBytes = 0;
    bool deleted = false;
};

struct EnvVar {
    std::string name, value;
};

struct Inspection {
    int pid = 0;
    unsigned sections = 0;                       // sections that were requested
    bool exited = false;                         // process no longer exists
    std::map<unsigned, std::string> errors;      // section -> human-readable reason it is unavailable
    ProcessDetails details;
    std::vector<ThreadInfo> threads;             // sorted by tid
    std::vector<FdInfo> fds;                     // sorted by fd
    std::vector<LibInfo> libs;                   // sorted by path
    std::vector<EnvVar> env;
};

using InspectionPtr = std::shared_ptr<const Inspection>;

class IProcessInspector {
public:
    virtual ~IProcessInspector() = default;
    // Never throws; vanished processes yield exited=true, denied reads yield errors[section].
    virtual InspectionPtr inspect(int pid, unsigned sections) = 0;
};

std::unique_ptr<IProcessInspector> createProcessInspector();

}  // namespace psm::core
