#pragma once
// Socket -> process attribution. /proc/net/* lists sockets by inode; the owning process is
// found by looking for "socket:[inode]" among the /proc/<pid>/fd links. Reading another
// user's fd table needs root or CAP_SYS_PTRACE, so some sockets stay unattributed.
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/net.hpp"

namespace psm::platform {

struct SocketOwner {
    int pid = 0;
    std::string comm;
    int count = 0;   // number of processes holding the socket
};

class SocketOwners {
public:
    explicit SocketOwners(std::string procRoot = "/proc") : root_(std::move(procRoot)) {}

    struct Scan {
        std::unordered_map<uint64_t, SocketOwner> byInode;
        int scanned = 0;   // processes whose fd table could be read
        int denied = 0;    // processes whose fd table could not (EACCES / EPERM)
    };
    // Reads every process's fd table. Lowest pid wins when several processes share a socket.
    Scan scanAll() const;
    // Stops at the first process holding `inode`. nullopt if nobody readable does.
    std::optional<SocketOwner> find(uint64_t inode) const;

    // Looks up the local socket bound to proto/addr/port in this network namespace's tables
    // (TCP or UDP, IPv4 and IPv6). Prefers an exact address match over a wildcard bind.
    std::optional<core::SocketInfo> findLocalSocket(core::SockProto proto, const std::string& addr, uint16_t port) const;

    const std::string& root() const { return root_; }

private:
    std::string root_;
};

}  // namespace psm::platform
