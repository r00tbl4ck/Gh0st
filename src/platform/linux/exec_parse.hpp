#pragma once
// Decoder for the kernel's process-events connector messages (linux/cn_proc.h). Pure, tested with synthetic buffers.
#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/exectrace.hpp"

namespace psm::platform {

// Walks every netlink message in `buf` and returns Exec events and Exit events of thread-group leaders
// (thread exits and forks are skipped). Malformed or truncated messages are ignored, never read past `len`.
std::vector<core::ExecEvent> parseConnectorBuffer(const uint8_t* buf, size_t len, double now);

}  // namespace psm::platform
