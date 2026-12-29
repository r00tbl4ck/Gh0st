#pragma once
// Process management (Phase 6): signals, priority, CPU affinity, with the safety policy kept in the
// platform-neutral core so the UI and the backend agree on what needs extra confirmation and what is refused.
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

enum class SignalAction { Terminate, Kill, Suspend, Resume };
const char* signalActionName(SignalAction a);

enum class ProtectionLevel {
    Normal,        // the user's own ordinary process
    OtherUser,     // owned by another user (will need privileges the app does not have unless run as root)
    System,        // root-owned or a system service: needs stronger confirmation
    Critical,      // PID 1, display server/session/compositor, login manager: could end the session or crash the machine
    KernelThread,  // cannot be signalled in a useful way
    Self           // Gh0st itself: refused
};

struct Protection {
    ProtectionLevel level = ProtectionLevel::Normal;
    std::string reason;   // shown to the user in the confirmation dialog
};

// ownerUid/ourUid decide Normal vs OtherUser vs System. `ppid` 2 marks kernel threads.
Protection classifyProcess(int pid, const std::string& name, unsigned ownerUid, unsigned ourUid, int ppid = 0);

bool validNiceValue(int n);

struct ControlResult {
    bool ok = false;
    std::string message;   // success summary or an honest error (including the permission explanation)
};

struct AffinityInfo {
    bool ok = false;
    std::string error;
    std::vector<int> cpus;       // CPUs the process may run on
    int cpuCount = 0;            // CPUs online in the system
};

class IProcessController {
public:
    virtual ~IProcessController() = default;
    // Process start time in seconds since epoch (as the sampler computes it), 0 if the process is gone.
    virtual double startTime(int pid) = 0;
    // Every mutating call takes the start time that the UI showed: if the PID has been reused since, the call refuses.
    virtual ControlResult signal(int pid, double expectedStart, SignalAction a) = 0;
    virtual ControlResult setNice(int pid, double expectedStart, int nice) = 0;
    virtual AffinityInfo getAffinity(int pid) = 0;
    virtual ControlResult setAffinity(int pid, double expectedStart, const std::vector<int>& cpus) = 0;
};
std::unique_ptr<IProcessController> createProcessController();

}  // namespace psm::core
