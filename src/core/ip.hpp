#pragma once
// Minimal, bounds-checked IPv4/IPv6 + UDP/TCP header decoder. Pure functions on
// byte buffers; shared by DNS monitoring now and packet inspection later.
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace psm::core {

struct IpPacket {
    bool ipv6 = false;
    uint8_t protocol = 0;                 // 6 = TCP, 17 = UDP
    std::string src, dst;                 // textual addresses
    uint16_t srcPort = 0, dstPort = 0;    // 0 for protocols without ports
    const uint8_t* payload = nullptr;     // L4 payload (UDP datagram body / TCP segment body)
    size_t payloadLen = 0;
    bool fragment = false;                // non-first or more-fragments IPv4 packet: payload is partial
};

// Decodes a packet that starts at the IP header. nullopt if truncated or not IPv4/IPv6.
// The returned payload pointer aims into `data`.
std::optional<IpPacket> decodeIp(const uint8_t* data, size_t len);

}  // namespace psm::core
