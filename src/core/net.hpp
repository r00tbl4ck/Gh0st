#pragma once
// Platform-neutral network data model (Phase 3): sockets, interfaces, resolver
// configuration and the sampler interface implemented by each platform backend.
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

enum class SockProto : uint8_t { Tcp, Udp, UdpLite, Raw, Unix };
const char* sockProtoName(SockProto p, bool ipv6);  // "TCP", "TCP6", "UDP", ... "UNIX"

// How a listening/bound socket is reachable, judged from its bind address only.
enum class BindScope : uint8_t {
    NotApplicable,   // Unix sockets, unbound sockets
    Loopback,        // 127.0.0.0/8, ::1
    AllInterfaces,   // 0.0.0.0, ::
    Multicast,       // bound to a multicast group address (mDNS, SSDP, ...)
    Specific         // one concrete (non-loopback) address
};
const char* bindScopeName(BindScope s);

struct SocketInfo {
    SockProto proto = SockProto::Tcp;
    bool ipv6 = false;
    std::string localAddr, remoteAddr;   // textual IP; for Unix: local = path, remote = ""
    uint16_t localPort = 0, remotePort = 0;
    std::string state;                   // "ESTABLISHED", "LISTEN", "UNCONNECTED", "CONNECTED", ...
    std::string sockType;                // Unix only: stream / dgram / seqpacket
    uint64_t inode = 0;
    uint32_t uid = 0;
    uint32_t txQueue = 0, rxQueue = 0;   // bytes queued (TCP) / in the socket buffers (UDP)
    BindScope scope = BindScope::NotApplicable;
    bool listening = false;              // TCP LISTEN, Unix listening
    bool bound = false;                  // UDP/raw socket bound to a local port and not connected
    int pid = 0;                         // 0 = owner unknown (see NetSnapshot::processesDenied)
    int ownerCount = 0;                  // processes holding a descriptor to this socket
    std::string process;                 // owner's comm
};

struct IfAddress {
    std::string addr;
    int prefix = 0;
    bool ipv6 = false;
    std::string scope;                   // "global", "link", "host" (IPv6 only)
};

struct InterfaceInfo {
    std::string name;
    int index = 0;
    std::string type;                    // Ethernet, Wi-Fi, Loopback, Bridge, Virtual (veth), Tunnel, ...
    bool up = false, running = false, loopback = false;
    std::string operState;               // "up", "down", "unknown", "dormant", ...
    int mtu = 0;
    std::string mac;
    int64_t speedMbps = -1;              // -1 = not reported (virtual / wireless / link down)
    std::string duplex;
    std::vector<IfAddress> addrs;
    uint64_t rxBytes = 0, txBytes = 0, rxPackets = 0, txPackets = 0;
    uint64_t rxErrors = 0, txErrors = 0, rxDropped = 0, txDropped = 0;
    double rxRate = 0, txRate = 0;       // bytes per second since previous sample (0 on the first)
};

enum NetParts : unsigned { NetIfaces = 1, NetSockets = 2 };

struct NetSnapshot {
    unsigned parts = 0;                  // which of NetParts were sampled
    double timestamp = 0;                // seconds since epoch
    double intervalSec = 0;              // since previous interface sample
    std::vector<InterfaceInfo> ifaces;
    std::vector<SocketInfo> sockets;
    int processesScanned = 0;            // processes whose fd table was readable
    int processesDenied = 0;             // processes whose fd table was not (needs root / CAP_SYS_PTRACE)
    double sampleCostMs = 0;
    bool first = false;
    std::vector<std::string> warnings;   // unreadable sources, reported instead of silently skipped
};
using NetSnapshotPtr = std::shared_ptr<const NetSnapshot>;

struct DnsConfig {
    std::vector<std::string> nameservers, searchDomains, options;
    std::string resolvConfPath = "/etc/resolv.conf";
    std::string resolvConfTarget;        // symlink target ("" if a regular file)
    bool resolvConfReadable = false;
    std::vector<std::string> upstreamServers;   // systemd-resolved's real upstreams, if its file exists
    std::string upstreamSource;
    std::string hostsOrder;              // "hosts:" line of nsswitch.conf
    bool localStub = false;              // every nameserver is a loopback address
};

using DnsConfigPtr = std::shared_ptr<const DnsConfig>;

class INetworkSampler {
public:
    virtual ~INetworkSampler() = default;
    virtual NetSnapshotPtr sample(unsigned parts) = 0;
    virtual DnsConfig dnsConfig() = 0;
};
std::unique_ptr<INetworkSampler> createNetworkSampler();

}  // namespace psm::core
