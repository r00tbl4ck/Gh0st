#pragma once
#include <chrono>
#include <string>
#include <unordered_map>

#include "core/disk.hpp"

namespace psm::platform {

class LinuxDiskSampler : public core::IDiskSampler {
public:
    explicit LinuxDiskSampler(std::string procRoot = "/proc", std::string sysRoot = "/sys");
    core::DiskSnapshotPtr sample(unsigned parts) override;

private:
    struct Static { std::string kind, parent, type, model, scheduler; uint64_t size = 0; bool rotational = false, removable = false; };
    Static staticInfo(const std::string& name);
    void sampleDevices(core::DiskSnapshot& out);
    void sampleFilesystems(core::DiskSnapshot& out);
    void sampleProcesses(core::DiskSnapshot& out);

    std::string proc_, sys_;
    std::unordered_map<std::string, Static> statics_;
    struct PrevDev { uint64_t rd = 0, wr = 0, rs = 0, ws = 0, rms = 0, wms = 0, io = 0; };
    std::unordered_map<std::string, PrevDev> prevDev_;
    std::chrono::steady_clock::time_point prevDevTime_{};
    bool haveDev_ = false;
    struct PrevProc { uint64_t rb = 0, wb = 0; };
    std::unordered_map<int, PrevProc> prevProc_;
    std::chrono::steady_clock::time_point prevProcTime_{};
    bool haveProc_ = false;
};

}  // namespace psm::platform
