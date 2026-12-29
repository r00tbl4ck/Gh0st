#pragma once
#include <string>

#include "core/memory.hpp"

namespace psm::platform {

class LinuxMemoryInspector : public core::IMemoryInspector {
public:
    explicit LinuxMemoryInspector(std::string procRoot = "/proc") : root_(std::move(procRoot)) {}
    core::ProcessMemoryPtr inspect(int pid) override;
    core::SystemMemoryPtr system() override;
    core::MemoryBytes readBytes(int pid, uint64_t addr, size_t len) override;

private:
    std::string root_;
};

}  // namespace psm::platform
