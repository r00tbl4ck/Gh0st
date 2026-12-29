#pragma once
// Low-level /proc readers and pure text parsers (parsers are unit-tested
// against fixture strings so they do not depend on the machine they run on).
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <map>

#include "core/inspect.hpp"
#include "core/types.hpp"

namespace psm::platform {

// Reads a whole (possibly "size 0") procfs file. nullopt on any error, including
// the process having vanished mid-read.
std::optional<std::string> readFile(const std::string& path, std::size_t maxBytes = 1u << 20);
// readlink(); on failure returns nullopt and stores errno in *err (if non-null).
std::optional<std::string> readLink(const std::string& path, int* err = nullptr);

struct CpuTimes {
    uint64_t user = 0, nice = 0, system = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
    uint64_t total() const { return user + nice + system + idle + iowait + irq + softirq + steal; }
    uint64_t idleAll() const { return idle + iowait; }
};

struct CpuSnapshot {
    CpuTimes total;
    std::vector<CpuTimes> cores;
    uint64_t bootTime = 0;  // btime, seconds since epoch
};

std::optional<CpuSnapshot> parseProcStat(std::string_view text);
// Percent busy between two samples; 0 if no time elapsed.
double cpuUsagePercent(const CpuTimes& prev, const CpuTimes& cur);

std::optional<core::MemInfo> parseMemInfo(std::string_view text);
std::optional<core::LoadAvg> parseLoadAvg(std::string_view text);
std::optional<double> parseUptime(std::string_view text);

struct ProcStat {
    int pid = 0;
    std::string comm;
    char state = '?';
    int ppid = 0;
    uint64_t utime = 0, stime = 0;
    long priority = 0, nice = 0, threads = 1;
    uint64_t startTicks = 0, vsize = 0;
    long rssPages = 0;
    long rtPriority = 0, policy = 0, processor = -1;  // 0 / 0 / -1 when the kernel omits them
};
// Parses /proc/<pid>/stat. Handles comm values containing spaces and parentheses.
std::optional<ProcStat> parseProcPidStat(std::string_view text);

struct StatM {
    uint64_t sizePages = 0, residentPages = 0, sharedPages = 0;
};
std::optional<StatM> parseStatM(std::string_view text);

// NUL-separated argv -> single space-separated string.
std::string cmdlineToString(std::string_view raw);

// "Key:\tvalue" files (/proc/<pid>/status, fdinfo). Values are trimmed.
std::map<std::string, std::string> parseKeyValue(std::string_view text);
// Decodes a capability bitmask to names such as "cap_net_raw" (unknown bits -> "cap_<n>").
std::vector<std::string> capabilityNames(uint64_t mask);
// Fills ProcessDetails identity/caps/memory fields from /proc/<pid>/status text.
void applyStatus(std::string_view statusText, core::ProcessDetails& d);
// Shared libraries (file mappings whose name contains ".so") aggregated by path, sorted by path.
std::vector<core::LibInfo> parseMapsLibraries(std::string_view mapsText);
// NUL-separated NAME=value block.
std::vector<core::EnvVar> parseEnviron(std::string_view raw);
// Limits table: soft/hard for "Max open files" (INT64_MAX == unlimited). false if absent.
bool parseOpenFilesLimit(std::string_view limitsText, int64_t& soft, int64_t& hard);
// fdinfo "flags:" (octal) -> "rw, append, nonblock, cloexec".
std::string fdModeString(unsigned long flags);
const char* schedPolicyName(long policy);

}  // namespace psm::platform
