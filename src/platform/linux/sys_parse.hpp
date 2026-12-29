#pragma once
// Pure parsers for memory and disk data under /proc and /sys. Unit-tested on fixtures.
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/disk.hpp"
#include "core/memory.hpp"

namespace psm::platform {

struct ParsedMaps {
    std::vector<core::MemRegion> regions;
    bool hasAccounting = false;   // input was smaps (Size/Rss/... lines present)
};
// Accepts /proc/<pid>/maps and /proc/<pid>/smaps. Classifies each region (kind, deleted).
ParsedMaps parseMapsOrSmaps(std::string_view text);

// Every "Name:  value [kB]" line of /proc/meminfo, in file order.
std::vector<std::pair<std::string, uint64_t>> parseMeminfoAll(std::string_view text);
// Selected /proc/vmstat counters (pgfault, pgmajfault, pswpin, pswpout, oom_kill, ...), in a fixed order.
std::vector<std::pair<std::string, uint64_t>> parseVmstatSelected(std::string_view text);

struct DiskstatsEntry {
    int major = 0, minor = 0;
    std::string name;
    uint64_t readsDone = 0, sectorsRead = 0, readMs = 0, writesDone = 0, sectorsWritten = 0, writeMs = 0, inFlight = 0, ioMs = 0;
};
std::vector<DiskstatsEntry> parseDiskstats(std::string_view text);

// /proc/self/mountinfo; pseudo/network flags set from the filesystem type. Octal escapes in paths are decoded.
std::vector<core::Filesystem> parseMountinfo(std::string_view text);

// "[mq-deadline] none kyber" -> "mq-deadline"
std::string activeScheduler(std::string_view text);

}  // namespace psm::platform
