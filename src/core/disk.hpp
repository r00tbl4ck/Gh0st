#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

struct DiskDevice {
    std::string name;                  // "nvme0n1", "sda1", "dm-0"
    int major = 0, minor = 0;
    std::string kind;                  // Disk, Partition, Virtual
    std::string parent;                // for partitions
    std::string type;                  // "NVMe SSD", "SSD", "HDD", "Loop", "Device-mapper", ...
    std::string model;
    std::string scheduler;
    uint64_t sizeBytes = 0;
    bool rotational = false, removable = false;
    // cumulative
    uint64_t readsDone = 0, writesDone = 0, readBytes = 0, writeBytes = 0;
    uint64_t readMs = 0, writeMs = 0, ioMs = 0;
    uint64_t inFlight = 0;
    // since previous sample (0 on the first)
    double readBps = 0, writeBps = 0, readIops = 0, writeIops = 0;
    double utilPercent = 0;            // share of time the device had I/O in flight
    double readLatencyMs = -1, writeLatencyMs = -1;   // average per completed request; -1 = no requests in the interval
};

struct Filesystem {
    std::string source, mountPoint, fsType, options;
    bool readOnly = false, pseudo = false, network = false;
    bool haveUsage = false;
    uint64_t totalBytes = 0, freeBytes = 0, availBytes = 0;   // avail = usable by unprivileged users
    uint64_t inodes = 0, inodesFree = 0;
    std::string usageError;
};

struct ProcessIo {
    int pid = 0;
    std::string name;
    uint64_t readBytes = 0, writeBytes = 0;   // storage-layer totals since the process started
    double readBps = 0, writeBps = 0;
};

enum DiskParts : unsigned { DiskDevices = 1, DiskFilesystems = 2, DiskProcesses = 4 };

struct DiskSnapshot {
    unsigned parts = 0;
    double intervalSec = 0;
    bool first = true;
    bool processRatesValid = false;   // per-process rates need two process samples
    std::vector<DiskDevice> devices;
    std::vector<Filesystem> filesystems;
    std::vector<ProcessIo> processes;
    int processesScanned = 0, processesDenied = 0;
    double sampleCostMs = 0;
    std::vector<std::string> warnings;
};
using DiskSnapshotPtr = std::shared_ptr<const DiskSnapshot>;

class IDiskSampler {
public:
    virtual ~IDiskSampler() = default;
    virtual DiskSnapshotPtr sample(unsigned parts) = 0;
};
std::unique_ptr<IDiskSampler> createDiskSampler();

}  // namespace psm::core
