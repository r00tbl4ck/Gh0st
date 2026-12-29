#pragma once
// Platform-neutral data model shared by the monitoring backends and the UI.
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

struct MemInfo {
    uint64_t totalKb = 0;
    uint64_t freeKb = 0;
    uint64_t availableKb = 0;
    uint64_t buffersKb = 0;
    uint64_t cachedKb = 0;
    uint64_t sreclaimableKb = 0;
    uint64_t shmemKb = 0;
    uint64_t swapTotalKb = 0;
    uint64_t swapFreeKb = 0;

    uint64_t usedKb() const { return totalKb > availableKb ? totalKb - availableKb : 0; }
    uint64_t swapUsedKb() const { return swapTotalKb > swapFreeKb ? swapTotalKb - swapFreeKb : 0; }
};

struct LoadAvg {
    double one = 0, five = 0, fifteen = 0;
    int runnable = 0;
    int totalTasks = 0;
};

struct ProcessInfo {
    int pid = 0;
    int ppid = 0;
    unsigned uid = 0;
    char state = '?';            // R S D Z T t I X ...
    std::string name;            // comm
    std::string cmdline;         // full argv joined by spaces ("" for kernel threads)
    std::string exePath;         // "" when unavailable
    std::string user;
    double cpuPercent = 0;       // 100 == one fully busy core (htop convention)
    uint64_t rssBytes = 0;
    uint64_t virtBytes = 0;
    uint64_t sharedBytes = 0;
    int threads = 1;
    int nice = 0;
    int priority = 0;
    uint64_t cpuTicks = 0;       // cumulative utime+stime
    double startEpoch = 0;       // seconds since Unix epoch
    bool metadataRestricted = false;  // exe/cwd/etc. denied for this user
};

struct SystemSnapshot {
    std::chrono::steady_clock::time_point taken;
    double elapsedSeconds = 0;     // since previous sample (0 for first)
    double sampleCostMs = 0;       // time spent collecting this snapshot
    bool first = true;

    double cpuTotal = 0;           // percent 0..100 across all cores
    std::vector<double> cpuCores;  // percent 0..100 each
    MemInfo mem;
    LoadAvg load;
    double uptimeSeconds = 0;
    int processCount = 0;
    int threadCount = 0;
    uint64_t fdAllocated = 0;
    uint64_t fdMax = 0;

    std::vector<ProcessInfo> processes;  // sorted by pid
    std::vector<int> started;            // pids that appeared since last sample
    std::vector<int> exited;             // pids that vanished since last sample
};

using SnapshotPtr = std::shared_ptr<const SystemSnapshot>;

class ISystemSampler {
public:
    virtual ~ISystemSampler() = default;
    // Collects a new snapshot. Never throws for vanished processes or EACCES.
    virtual SnapshotPtr sample() = 0;
};

std::unique_ptr<ISystemSampler> createSystemSampler();

}  // namespace psm::core
