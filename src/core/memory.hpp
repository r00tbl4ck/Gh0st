#pragma once
// Memory inspection (Phase 4): per-process mappings with accounting, system-wide counters, and a
// strictly read-only byte reader. There is deliberately no write interface.
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace psm::core {

struct MemRegion {
    uint64_t start = 0, end = 0;
    std::string perms;                 // "rw-p"
    uint64_t offset = 0;
    std::string dev;
    uint64_t inode = 0;
    std::string path;                  // mapped file, or "[heap]", "[stack]", ... ; "" = anonymous
    std::string kind;                  // Code/library, Data file, Heap, Stack, Anonymous, vDSO, ...
    bool deleted = false;              // mapped file was unlinked
    // From smaps (kB); all zero when smaps was unreadable.
    uint64_t sizeKb = 0, rssKb = 0, pssKb = 0;
    uint64_t sharedCleanKb = 0, sharedDirtyKb = 0, privateCleanKb = 0, privateDirtyKb = 0;
    uint64_t anonymousKb = 0, swapKb = 0, lockedKb = 0;

    bool readable() const { return perms.size() > 0 && perms[0] == 'r'; }
    bool writable() const { return perms.size() > 1 && perms[1] == 'w'; }
    bool executable() const { return perms.size() > 2 && perms[2] == 'x'; }
    bool shared() const { return perms.size() > 3 && perms[3] == 's'; }
};

struct ProcessMemory {
    int pid = 0;
    bool exited = false;
    bool haveSmaps = false;
    std::string error;                 // why maps/smaps could not be read (permission, ...)
    std::string smapsNote;             // maps readable but accounting not
    std::vector<MemRegion> regions;
    // Totals over all regions (kB), valid when haveSmaps.
    uint64_t rssKb = 0, pssKb = 0, swapKb = 0, anonymousKb = 0, sharedKb = 0, privateKb = 0, mappedKb = 0;
    uint64_t writableExecutable = 0;   // number of regions that are both writable and executable
};
using ProcessMemoryPtr = std::shared_ptr<const ProcessMemory>;

struct SystemMemory {
    std::vector<std::pair<std::string, uint64_t>> meminfo;   // name -> kB (counts such as HugePages_Total are in pages)
    std::vector<std::pair<std::string, uint64_t>> vmstat;    // selected cumulative counters (pages / events)
    std::string ptraceScope;           // "" if the Yama LSM is absent
    double timestamp = 0;
    uint64_t get(const std::string& k) const {
        for (auto& e : meminfo)
            if (e.first == k) return e.second;
        return 0;
    }
};
using SystemMemoryPtr = std::shared_ptr<const SystemMemory>;

struct MemoryBytes {
    bool ok = false;
    std::string error;
    std::vector<uint8_t> data;
};

class IMemoryInspector {
public:
    virtual ~IMemoryInspector() = default;
    virtual ProcessMemoryPtr inspect(int pid) = 0;
    virtual SystemMemoryPtr system() = 0;
    // Read-only copy of up to 64 KiB at `addr`. Fails (with the reason) for unmapped, unreadable or forbidden ranges.
    virtual MemoryBytes readBytes(int pid, uint64_t addr, size_t len) = 0;
};
std::unique_ptr<IMemoryInspector> createMemoryInspector();

}  // namespace psm::core
