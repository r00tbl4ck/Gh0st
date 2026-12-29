#pragma once
#include <cstdint>
#include <string>

namespace psm::core {

// 1536 -> "1.5 KiB"
std::string formatBytes(uint64_t bytes);
// 93784 -> "1d 02:03:04"; < 1 day -> "02:03:04"
std::string formatDuration(double seconds);

}  // namespace psm::core
