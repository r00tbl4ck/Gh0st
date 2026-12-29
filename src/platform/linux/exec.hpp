#pragma once
// Runs a program without a shell (argv only), captures stdout/stderr, enforces a timeout.
#include <string>
#include <vector>

namespace psm::platform {

struct CommandResult {
    bool started = false;      // fork/exec succeeded
    bool timedOut = false;
    int exitCode = -1;         // -1 when not exited normally
    std::string out, err;
};

CommandResult runCommand(const std::vector<std::string>& argv, int timeoutMs = 8000, size_t maxBytes = 8u << 20);

}  // namespace psm::platform
