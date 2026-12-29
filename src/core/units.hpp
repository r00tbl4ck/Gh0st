#pragma once
// systemd timers and sockets (read-only views).
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "core/services.hpp"

namespace psm::core {

struct TimerUnit {
    std::string name, description, activates;
    std::string activeState, subState, fileState, result;
    std::vector<std::string> schedule;   // "OnCalendar=Mon *-*-* 00:00:00", "OnUnitActiveUSec=1d", ...
    double nextEpoch = -1, lastEpoch = -1;   // seconds since epoch, -1 = never / not scheduled
};

struct SocketUnit {
    std::string name, description;
    std::string activeState, subState, fileState;
    std::vector<std::string> triggers;   // units started on demand
    std::vector<std::string> listen;     // "/run/dbus/system_bus_socket (Stream)", "[::]:22 (Stream)"
    bool accept = false;                 // one service instance per connection
    int64_t accepted = -1, connections = -1;
};

struct TimerList {
    ServiceScope scope = ServiceScope::System;
    double timestamp = 0, costMs = 0;
    std::vector<TimerUnit> timers;
    std::string error;
};
struct SocketList {
    ServiceScope scope = ServiceScope::System;
    double timestamp = 0, costMs = 0;
    std::vector<SocketUnit> sockets;
    std::string error;
};
using TimerListPtr = std::shared_ptr<const TimerList>;
using SocketListPtr = std::shared_ptr<const SocketList>;

class IUnitManager {
public:
    virtual ~IUnitManager() = default;
    virtual TimerListPtr timers(ServiceScope scope) = 0;
    virtual SocketListPtr sockets(ServiceScope scope) = 0;
};
std::unique_ptr<IUnitManager> createUnitManager();

}  // namespace psm::core
