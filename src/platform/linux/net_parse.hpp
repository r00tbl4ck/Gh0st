#pragma once
// Pure text parsers for /proc/net/* and resolver configuration. Unit-tested on fixtures.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "core/net.hpp"

namespace psm::platform {

// "0100007F" (IPv4) or a 32-hex-digit IPv6 value, as printed by /proc/net/{tcp,udp,raw}[6]
// (each 32-bit word in host byte order) -> "127.0.0.1" / "::1". Empty string on malformed input.
std::string procHexToAddress(std::string_view hex);
// Scope of a textual bind address.
core::BindScope classifyBind(const std::string& addr);

const char* tcpStateName(unsigned st);

// /proc/net/{tcp,tcp6,udp,udp6,udplite,udplite6,raw,raw6}. Malformed lines are skipped.
std::vector<core::SocketInfo> parseProcNetInet(std::string_view text, core::SockProto proto, bool ipv6);
// /proc/net/unix
std::vector<core::SocketInfo> parseProcNetUnix(std::string_view text);

struct NetDevEntry {
    std::string name;
    uint64_t rxBytes = 0, rxPackets = 0, rxErrors = 0, rxDropped = 0;
    uint64_t txBytes = 0, txPackets = 0, txErrors = 0, txDropped = 0;
};
std::vector<NetDevEntry> parseNetDev(std::string_view text);

// resolv.conf syntax: nameserver / search / domain / options. Fills nameservers, searchDomains, options.
void parseResolvConf(std::string_view text, core::DnsConfig& out);
// The "hosts:" line of nsswitch.conf ("" if absent), comments stripped.
std::string parseNsswitchHosts(std::string_view text);

}  // namespace psm::platform
