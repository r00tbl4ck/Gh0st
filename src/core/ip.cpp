#include "core/ip.hpp"

#include <arpa/inet.h>

namespace psm::core {

namespace {
uint16_t be16(const uint8_t* p) { return uint16_t((p[0] << 8) | p[1]); }
}  // namespace

std::optional<IpPacket> decodeIp(const uint8_t* d, size_t len) {
    if (len < 1) return std::nullopt;
    IpPacket pk;
    const uint8_t* l4 = nullptr;
    size_t l4len = 0;
    char buf[INET6_ADDRSTRLEN];

    const int ver = d[0] >> 4;
    if (ver == 4) {
        if (len < 20) return std::nullopt;
        const size_t ihl = size_t(d[0] & 0x0f) * 4;
        if (ihl < 20 || len < ihl) return std::nullopt;
        const size_t total = be16(d + 2);
        if (total < ihl) return std::nullopt;
        const size_t end = total < len ? total : len;   // tolerate trailing padding, never read past the buffer
        pk.protocol = d[9];
        const uint16_t frag = be16(d + 6);
        pk.fragment = (frag & 0x1fff) != 0 || (frag & 0x2000) != 0;
        if (!inet_ntop(AF_INET, d + 12, buf, sizeof buf)) return std::nullopt;
        pk.src = buf;
        if (!inet_ntop(AF_INET, d + 16, buf, sizeof buf)) return std::nullopt;
        pk.dst = buf;
        l4 = d + ihl;
        l4len = end - ihl;
        if ((frag & 0x1fff) != 0) {   // not the first fragment: no L4 header here
            pk.payload = l4;
            pk.payloadLen = l4len;
            return pk;
        }
    } else if (ver == 6) {
        if (len < 40) return std::nullopt;
        pk.ipv6 = true;
        const size_t plen = be16(d + 4);
        size_t avail = len - 40;
        if (plen != 0 && plen < avail) avail = plen;
        uint8_t next = d[6];
        if (!inet_ntop(AF_INET6, d + 8, buf, sizeof buf)) return std::nullopt;
        pk.src = buf;
        if (!inet_ntop(AF_INET6, d + 24, buf, sizeof buf)) return std::nullopt;
        pk.dst = buf;
        l4 = d + 40;
        l4len = avail;
        // Skip hop-by-hop (0), routing (43), destination options (60); stop at anything else.
        for (int guard = 0; guard < 8 && (next == 0 || next == 43 || next == 60); ++guard) {
            if (l4len < 8) return std::nullopt;
            const size_t hl = (size_t(l4[1]) + 1) * 8;
            if (hl > l4len) return std::nullopt;
            next = l4[0];
            l4 += hl;
            l4len -= hl;
        }
        if (next == 44) {   // fragment header: only the first fragment carries an L4 header
            if (l4len < 8) return std::nullopt;
            const uint16_t fo = be16(l4 + 2);
            next = l4[0];
            l4 += 8;
            l4len -= 8;
            pk.fragment = true;
            if ((fo & 0xfff8) != 0) {
                pk.protocol = next;
                pk.payload = l4;
                pk.payloadLen = l4len;
                return pk;
            }
        }
        pk.protocol = next;
    } else {
        return std::nullopt;
    }

    if (pk.protocol == 17) {          // UDP
        if (l4len < 8) return std::nullopt;
        pk.srcPort = be16(l4);
        pk.dstPort = be16(l4 + 2);
        size_t ulen = be16(l4 + 4);
        if (ulen < 8) return std::nullopt;
        ulen -= 8;
        pk.payload = l4 + 8;
        pk.payloadLen = ulen < l4len - 8 ? ulen : l4len - 8;
    } else if (pk.protocol == 6) {    // TCP
        if (l4len < 20) return std::nullopt;
        pk.srcPort = be16(l4);
        pk.dstPort = be16(l4 + 2);
        const size_t off = size_t(l4[12] >> 4) * 4;
        if (off < 20 || off > l4len) return std::nullopt;
        pk.payload = l4 + off;
        pk.payloadLen = l4len - off;
    } else {
        pk.payload = l4;
        pk.payloadLen = l4len;
    }
    return pk;
}

}  // namespace psm::core
