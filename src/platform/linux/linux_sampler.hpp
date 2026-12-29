#pragma once
#include <sys/types.h>

#include <chrono>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include "core/types.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::platform {

// Reads /proc to build SystemSnapshots. Keeps the previous sample to compute
// CPU deltas and started/exited process sets. Not thread-safe: use from one thread.
class LinuxSampler final : public core::ISystemSampler {
public:
    explicit LinuxSampler(std::string procRoot = "/proc");
    core::SnapshotPtr sample() override;

private:
    struct Known {
        uint64_t startTicks = 0;
        uint64_t cpuTicks = 0;
        std::string comm, cmdline, exe;
        bool restricted = false;
    };

    bool readProcess(int pid, core::ProcessInfo& out, double elapsedTicks, bool havePrev);
    const std::string& userName(uid_t uid);

    std::string root_;
    long hz_;
    long pageSize_;
    std::optional<CpuSnapshot> prevCpu_;
    std::chrono::steady_clock::time_point prevTime_{};
    std::unordered_map<int, Known> known_;
    std::unordered_map<uid_t, std::string> users_;
    std::unordered_set<int> prevPids_;
    uint64_t bootTime_ = 0;
    bool first_ = true;
};

}  // namespace psm::platform
