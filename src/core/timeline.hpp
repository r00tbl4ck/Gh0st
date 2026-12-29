#pragma once
// Event timeline (Phase 5): turns consecutive snapshots into discrete events. Events are only what changed
// between two samples, so their time resolution is the sampling interval and anything that started and ended
// within one interval is not seen. The first snapshot of each source is a baseline, not a burst of events.
#include "core/exectrace.hpp"
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "core/net.hpp"
#include "core/security.hpp"
#include "core/services.hpp"
#include "core/types.hpp"

namespace psm::core {

enum class EventCategory : uint8_t { Process, Network, Service, Interface, Monitor };
const char* eventCategoryName(EventCategory c);

struct TimelineEvent {
    uint64_t seq = 0;
    double time = 0;                  // seconds since epoch
    EventCategory category = EventCategory::Process;
    std::string kind;                 // "started", "exited", "connected", "closed", "listening", "stopped listening", ...
    std::string title;                // "firefox (pid 1234)"
    std::string detail;
    Severity severity = Severity::Info;
    int pid = 0;
};

class TimelineBuilder {
public:
    // Each feed returns the events caused by that snapshot (empty for a baseline).
    std::vector<TimelineEvent> feed(const SystemSnapshot& s, double nowEpoch);
    std::vector<TimelineEvent> feed(const NetSnapshot& s);
    std::vector<TimelineEvent> feed(const ServiceList& s);
    // Real-time exec/exit events. Pids reported here are not reported again by the next snapshot diff.
    std::vector<TimelineEvent> feed(const std::vector<ExecEvent>& ev);

    uint64_t nextSeq() const { return seq_; }
    // Forget the socket baseline (after socket sampling was paused, so the gap is not reported as a burst of events).
    void resetSockets() { haveSockets_ = false; prevSockets_.clear(); }

private:
    TimelineEvent make(double t, EventCategory c, std::string kind, std::string title, std::string detail, Severity sev, int pid);
    uint64_t seq_ = 1;
    std::map<int, double> tracedExec_, tracedExit_, execTime_;   // pid -> time reported by the trace
    void pruneTraced(double now);

    bool haveSys_ = false;
    std::map<int, ProcessInfo> prevProcs_;

    bool haveSockets_ = false, haveIfaces_ = false;
    std::map<std::string, SocketInfo> prevSockets_;   // established + listening, keyed
    std::map<std::string, InterfaceInfo> prevIfaces_;

    std::map<int, bool> haveSvc_;                     // per scope
    std::map<int, std::map<std::string, ServiceUnit>> prevSvc_;
};

}  // namespace psm::core
