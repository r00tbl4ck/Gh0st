#pragma once
#include <chrono>
#include <string>
#include <unordered_map>

#include "core/inspect.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::platform {

// Not thread-safe; owned by the monitor thread. Remembers per-thread CPU ticks of the
// last inspected PID so thread CPU % can be computed between consecutive calls.
class LinuxInspector final : public core::IProcessInspector {
public:
    explicit LinuxInspector(std::string procRoot = "/proc");
    core::InspectionPtr inspect(int pid, unsigned sections) override;

private:
    void overview(const std::string& dir, core::Inspection& out);
    void threads(const std::string& dir, core::Inspection& out);
    void fds(const std::string& dir, core::Inspection& out);
    void libs(const std::string& dir, core::Inspection& out);
    void env(const std::string& dir, core::Inspection& out);

    std::string root_;
    long hz_;
    uint64_t bootTime_ = 0;
    int lastPid_ = 0;
    std::chrono::steady_clock::time_point lastThreadTime_{};
    std::unordered_map<int, uint64_t> lastThreadTicks_;
};

}  // namespace psm::platform
