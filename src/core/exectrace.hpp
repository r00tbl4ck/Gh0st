#pragma once
// Real-time process exec/exit tracing (catches processes that live shorter than one sampling interval).
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

struct ExecEvent {
    enum class Kind { Exec, Exit };
    Kind kind = Kind::Exec;
    double time = 0;            // seconds since epoch, when Gh0st received the event
    int pid = 0;                // thread-group id (the "process id" users see)
    int ppid = 0;
    int exitCode = 0;           // Exit: exit status, or the signal number when signalled
    bool signalled = false;
    // Exec only, read from /proc right after the event. A process that already exited leaves these empty and gone=true.
    std::string comm, cmdline, exe, user, parentComm;
    unsigned uid = 0;
    bool gone = false;
};

struct ExecTraceStats {
    uint64_t events = 0;
    uint64_t lost = 0;          // kernel dropped events because we read too slowly (ENOBUFS)
};

class IExecTracer {
public:
    virtual ~IExecTracer() = default;
    // false + error text (including how to grant CAP_NET_ADMIN) when the kernel refuses the subscription.
    virtual bool start(std::string& error) = 0;
    virtual void stop() = 0;
    virtual bool running() const = 0;
    virtual std::vector<ExecEvent> poll() = 0;   // non-blocking
    virtual ExecTraceStats stats() const = 0;
};
std::unique_ptr<IExecTracer> createExecTracer();

}  // namespace psm::core
