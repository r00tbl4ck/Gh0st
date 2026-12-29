#include "core/packet.hpp"

#include <arpa/inet.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "core/dns.hpp"
#include "core/ip.hpp"

namespace psm::core {

namespace {

uint16_t be16(const uint8_t* p) { return uint16_t((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }

std::string fmt(const char* f, ...) __attribute__((format(printf, 1, 2)));
std::string fmt(const char* f, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof buf, f, ap);
    va_end(ap);
    return buf;
}

std::string mac(const uint8_t* p) { return fmt("%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5]); }
std::string ip4(const uint8_t* p) { return fmt("%u.%u.%u.%u", p[0], p[1], p[2], p[3]); }

// Where the network layer starts.
struct L2 {
    bool ok = false;
    size_t netOff = 0;
    uint16_t ethertype = 0;   // 0x0800 IPv4, 0x86dd IPv6, 0x0806 ARP, ...
    std::string src, dst, ifname;
    size_t l2Len = 0;
    const char* name = "Ethernet II";
    int vlan = -1;
};

L2 parseL2(int lt, const uint8_t* d, size_t n) {
    L2 r;
    if (lt == LinkEthernet) {
        if (n < 14) return r;
        r.dst = mac(d);
        r.src = mac(d + 6);
        uint16_t et = be16(d + 12);
        size_t off = 14;
        while ((et == 0x8100 || et == 0x88a8) && n >= off + 4) {
            r.vlan = be16(d + off) & 0x0fff;
            et = be16(d + off + 2);
            off += 4;
        }
        r.ethertype = et;
        r.netOff = off;
        r.l2Len = off;
        r.ok = true;
    } else if (lt == LinkLinuxSll) {
        if (n < 16) return r;
        const unsigned halen = be16(d + 4);
        if (halen == 6) r.src = mac(d + 6);
        r.ethertype = be16(d + 14);
        r.netOff = r.l2Len = 16;
        r.name = "Linux cooked capture v1";
        r.ok = true;
    } else if (lt == LinkLinuxSll2) {
        if (n < 20) return r;
        if (d[11] == 6) r.src = mac(d + 12);
        r.ethertype = be16(d);
        r.netOff = r.l2Len = 20;
        r.name = "Linux cooked capture v2";
        r.ok = true;
    } else if (lt == LinkRaw || lt == LinkIpv4 || lt == LinkIpv6) {
        if (n < 1) return r;
        r.ethertype = (d[0] >> 4) == 6 ? 0x86dd : 0x0800;
        r.netOff = 0;
        r.l2Len = 0;
        r.name = nullptr;
        r.ok = true;
    }
    return r;
}

const char* icmpType(uint8_t t) {
    switch (t) {
        case 0: return "Echo reply";
        case 3: return "Destination unreachable";
        case 4: return "Source quench";
        case 5: return "Redirect";
        case 8: return "Echo request";
        case 9: return "Router advertisement";
        case 10: return "Router solicitation";
        case 11: return "Time exceeded";
        case 12: return "Parameter problem";
        case 13: return "Timestamp request";
        case 14: return "Timestamp reply";
        default: return "ICMP";
    }
}
const char* icmp6Type(uint8_t t) {
    switch (t) {
        case 1: return "Destination unreachable";
        case 2: return "Packet too big";
        case 3: return "Time exceeded";
        case 4: return "Parameter problem";
        case 128: return "Echo request";
        case 129: return "Echo reply";
        case 130: return "Multicast listener query";
        case 131: return "Multicast listener report";
        case 133: return "Router solicitation";
        case 134: return "Router advertisement";
        case 135: return "Neighbor solicitation";
        case 136: return "Neighbor advertisement";
        case 143: return "Multicast listener report v2";
        default: return "ICMPv6";
    }
}

std::string tcpFlags(uint8_t f) {
    static const char* names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
    std::string s;
    for (int i = 0; i < 8; ++i)
        if (f & (1 << i)) s += (s.empty() ? "" : ", ") + std::string(names[i]);
    return s.empty() ? "none" : s;
}

const char* tlsVersion(uint16_t v) {
    switch (v) {
        case 0x0300: return "SSL 3.0";
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2";
        case 0x0304: return "TLS 1.3";
        default: return "TLS";
    }
}

// TLS record at the start of a TCP payload. Returns a short description ("" if it does not look like TLS);
// extracts the SNI host name from a ClientHello when present.
std::string tlsInfo(const uint8_t* p, size_t n, std::string* sni = nullptr) {
    if (n < 6 || p[1] != 3 || p[2] > 4) return "";
    const uint8_t type = p[0];
    const size_t reclen = be16(p + 3);
    if (type < 20 || type > 24 || reclen == 0 || reclen > 18432) return "";
    const std::string ver = tlsVersion(be16(p + 1));
    if (type == 23) return ver + " Application Data";
    if (type == 21) return ver + " Alert";
    if (type == 20) return ver + " Change Cipher Spec";
    if (type != 22) return "";
    const uint8_t hs = p[5];
    if (hs == 2) return ver + " Server Hello";
    if (hs == 11) return ver + " Certificate";
    if (hs == 1) {
        // ClientHello: skip version(2) random(32) session id, cipher suites, compression, then extensions.
        size_t o = 5 + 4 + 2 + 32;
        auto skip8 = [&] { if (o + 1 > n) return false; o += 1 + p[o]; return o <= n; };
        auto skip16 = [&] { if (o + 2 > n) return false; o += 2 + be16(p + o); return o <= n; };
        std::string host;
        if (skip8() && skip16() && skip8() && o + 2 <= n) {
            size_t extEnd = o + 2 + be16(p + o);
            o += 2;
            if (extEnd > n) extEnd = n;
            while (o + 4 <= extEnd) {
                const unsigned et = be16(p + o), el = be16(p + o + 2);
                o += 4;
                if (o + el > extEnd) break;
                if (et == 0 && el >= 5) {   // server_name
                    const size_t nl = be16(p + o + 3);
                    if (p[o + 2] == 0 && 5 + nl <= el) host.assign(reinterpret_cast<const char*>(p + o + 5), nl);
                }
                o += el;
            }
        }
        if (sni) *sni = host;
        return ver + " Client Hello" + (host.empty() ? "" : " (SNI " + host + ")");
    }
    return ver + " Handshake";
}

std::string httpLine(const uint8_t* p, size_t n) {
    static const char* starts[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "HTTP/1."};
    for (const char* s : starts) {
        const size_t l = std::strlen(s);
        if (n >= l && std::memcmp(p, s, l) == 0) {
            std::string line;
            for (size_t i = 0; i < n && i < 120 && p[i] != '\r' && p[i] != '\n'; ++i) line += (p[i] >= 0x20 && p[i] < 0x7f) ? char(p[i]) : '?';
            return line;
        }
    }
    return "";
}

std::string dnsSummary(const DnsMessage& m) {
    std::string s = m.response ? "Response" : "Query";
    s += fmt(" 0x%04x", m.id);
    if (!m.questions.empty()) s += " " + m.questions[0].type + " " + m.questions[0].name;
    if (m.response) {
        s += " " + m.rcode;
        for (size_t i = 0; i < m.answers.size() && i < 3; ++i) s += " " + m.answers[i].data;
        if (m.answers.size() > 3) s += " …";
    }
    return s;
}

}  // namespace

void summarize(PacketRecord& p) {
    p.protocol = "Unknown";
    p.info.clear();
    p.src = p.dst = "";
    p.srcPort = p.dstPort = 0;
    const uint8_t* d = p.data.data();
    const size_t n = p.data.size();
    L2 l2 = parseL2(p.linkType, d, n);
    if (!l2.ok) {
        p.info = fmt("%zu bytes, unsupported link type %d", n, p.linkType);
        return;
    }
    p.src = l2.src;
    p.dst = l2.dst;
    if (l2.ethertype == 0x0806) {
        p.protocol = "ARP";
        const uint8_t* a = d + l2.netOff;
        if (n >= l2.netOff + 28 && a[4] == 6 && a[5] == 4) {
            const unsigned op = be16(a + 6);
            p.src = ip4(a + 14);
            p.dst = ip4(a + 24);
            if (op == 1) p.info = "Who has " + ip4(a + 24) + "? Tell " + ip4(a + 14);
            else if (op == 2) p.info = ip4(a + 14) + " is at " + mac(a + 8);
            else p.info = fmt("ARP opcode %u", op);
        } else {
            p.info = "ARP (truncated or non-IPv4)";
        }
        return;
    }
    if (l2.ethertype != 0x0800 && l2.ethertype != 0x86dd) {
        p.protocol = "Ethernet";
        p.info = fmt("EtherType 0x%04x, %zu bytes", l2.ethertype, n);
        return;
    }
    auto ip = decodeIp(d + l2.netOff, n - l2.netOff);
    if (!ip) {
        p.protocol = l2.ethertype == 0x0800 ? "IPv4" : "IPv6";
        p.info = "truncated or malformed header";
        return;
    }
    p.src = ip->src;
    p.dst = ip->dst;
    p.srcPort = ip->srcPort;
    p.dstPort = ip->dstPort;
    const uint8_t* pl = ip->payload;
    const size_t pn = ip->payloadLen;
    if (ip->fragment && ip->srcPort == 0 && ip->dstPort == 0 && (ip->protocol == 6 || ip->protocol == 17)) {
        p.protocol = ip->ipv6 ? "IPv6" : "IPv4";
        p.info = "fragmented datagram (continuation)";
        return;
    }
    switch (ip->protocol) {
        case 1:
            p.protocol = "ICMP";
            p.info = pn >= 2 ? fmt("%s (type %u, code %u)", icmpType(pl[0]), pl[0], pl[1]) : "ICMP (truncated)";
            break;
        case 58:
            p.protocol = "ICMPv6";
            p.info = pn >= 2 ? fmt("%s (type %u)", icmp6Type(pl[0]), pl[0]) : "ICMPv6 (truncated)";
            break;
        case 17: {
            p.protocol = "UDP";
            p.info = fmt("%u → %u  Len=%zu", ip->srcPort, ip->dstPort, pn);
            const uint16_t a = ip->srcPort, b = ip->dstPort;
            if (a == 53 || b == 53 || a == 5353 || b == 5353 || a == 5355 || b == 5355) {
                if (auto m = parseDnsMessage(pl, pn)) {
                    p.protocol = (a == 5353 || b == 5353) ? "mDNS" : (a == 5355 || b == 5355) ? "LLMNR" : "DNS";
                    p.info = dnsSummary(*m);
                }
            } else if ((a == 67 || a == 68) && (b == 67 || b == 68)) {
                p.protocol = "DHCP";
                p.info = fmt("%s  (BOOTP op %u)", pn >= 1 && pl[0] == 1 ? "Request" : "Reply", pn >= 1 ? pl[0] : 0u);
            } else if (a == 123 || b == 123) {
                p.protocol = "NTP";
                p.info = pn >= 1 ? fmt("version %u, mode %u", (pl[0] >> 3) & 7, pl[0] & 7) : "NTP";
            } else if (b == 443 || a == 443) {
                p.protocol = "QUIC?";
                p.info = fmt("%u → %u  Len=%zu (UDP/443, usually QUIC; payload is encrypted)", a, b, pn);
            }
            break;
        }
        case 6: {
            p.protocol = "TCP";
            // The TCP header sits right before the payload; find it by its data-offset byte and the ports.
            const uint8_t* th = nullptr;
            for (size_t cand = 20; cand <= 60; cand += 4) {
                if (pl >= d + cand && size_t(pl - d) >= cand) {
                    const uint8_t* t = pl - cand;
                    if (size_t(t[12] >> 4) * 4 == cand && be16(t) == ip->srcPort && be16(t + 2) == ip->dstPort) {
                        th = t;
                        break;
                    }
                }
            }
            if (th) {
                const uint8_t fl = th[13];
                p.info = fmt("%u → %u  [%s]  Seq=%u Ack=%u Win=%u Len=%zu", ip->srcPort, ip->dstPort, tcpFlags(fl).c_str(), be32(th + 4), be32(th + 8), be16(th + 14), pn);
            } else {
                p.info = fmt("%u → %u  Len=%zu", ip->srcPort, ip->dstPort, pn);
            }
            const uint16_t a = ip->srcPort, b = ip->dstPort;
            if (pn > 0) {
                if (a == 53 || b == 53) {
                    if (pn >= 2 && size_t(be16(pl)) + 2 == pn)
                        if (auto m = parseDnsMessage(pl + 2, pn - 2)) {
                            p.protocol = "DNS";
                            p.info = "TCP " + dnsSummary(*m);
                        }
                } else if (std::string t = tlsInfo(pl, pn); !t.empty()) {
                    p.protocol = "TLS";
                    p.info = t;
                } else if (std::string h = httpLine(pl, pn); !h.empty()) {
                    p.protocol = "HTTP";
                    p.info = h;
                }
            }
            break;
        }
        default:
            p.protocol = fmt("IP proto %u", ip->protocol);
            p.info = fmt("%zu bytes of payload", pn);
    }
}

DissectNode dissect(const PacketRecord& p) {
    DissectNode root;
    const uint8_t* d = p.data.data();
    const size_t n = p.data.size();
    root.text = fmt("Frame %llu: %u bytes on wire, %zu bytes captured", (unsigned long long)p.no, p.wireLen, n);
    root.offset = 0;
    root.length = n;
    auto add = [](DissectNode& parent, std::string text, size_t off, size_t len) -> DissectNode& {
        parent.children.push_back({std::move(text), off, len, {}});
        return parent.children.back();
    };
    if (!p.ifname.empty()) add(root, "Interface: " + p.ifname, 0, 0);

    L2 l2 = parseL2(p.linkType, d, n);
    if (!l2.ok) {
        add(root, fmt("Unsupported link type %d", p.linkType), 0, n);
        return root;
    }
    if (l2.name) {
        DissectNode& e = add(root, l2.name, 0, l2.l2Len);
        if (p.linkType == LinkEthernet) {
            add(e, "Destination: " + l2.dst, 0, 6);
            add(e, "Source: " + l2.src, 6, 6);
            if (l2.vlan >= 0) add(e, fmt("802.1Q VLAN id: %d", l2.vlan), 14, 4);
            add(e, fmt("Type: 0x%04x", l2.ethertype), l2.netOff - 2, 2);
        } else if (p.linkType == LinkLinuxSll2) {
            add(e, fmt("Interface index: %u", be32(d + 4)), 4, 4);
            add(e, fmt("Packet type: %u", d[10]), 10, 1);
            add(e, fmt("Protocol: 0x%04x", l2.ethertype), 0, 2);
        } else {
            add(e, fmt("Packet type: %u", be16(d)), 0, 2);
            add(e, fmt("Protocol: 0x%04x", l2.ethertype), 14, 2);
        }
    }
    const size_t no = l2.netOff;
    if (l2.ethertype == 0x0806) {
        DissectNode& a = add(root, "Address Resolution Protocol", no, n > no ? n - no : 0);
        if (n >= no + 28) {
            add(a, fmt("Opcode: %u (%s)", be16(d + no + 6), be16(d + no + 6) == 1 ? "request" : be16(d + no + 6) == 2 ? "reply" : "other"), no + 6, 2);
            add(a, "Sender MAC: " + mac(d + no + 8), no + 8, 6);
            add(a, "Sender IP: " + ip4(d + no + 14), no + 14, 4);
            add(a, "Target MAC: " + mac(d + no + 18), no + 18, 6);
            add(a, "Target IP: " + ip4(d + no + 24), no + 24, 4);
        }
        return root;
    }
    if (l2.ethertype != 0x0800 && l2.ethertype != 0x86dd) {
        add(root, fmt("Payload (EtherType 0x%04x): %zu bytes", l2.ethertype, n - no), no, n - no);
        return root;
    }
    auto ip = decodeIp(d + no, n - no);
    if (!ip) {
        add(root, "IP header truncated or malformed", no, n - no);
        return root;
    }
    size_t l4off = size_t(ip->payload - d);
    size_t ipHdr = l4off - no;
    if (!ip->ipv6) {
        const uint8_t* h = d + no;
        DissectNode& i = add(root, "Internet Protocol Version 4, Src: " + ip->src + ", Dst: " + ip->dst, no, ipHdr);
        add(i, fmt("Header length: %zu bytes", size_t(h[0] & 15) * 4), no, 1);
        add(i, fmt("DSCP/ECN: 0x%02x", h[1]), no + 1, 1);
        add(i, fmt("Total length: %u", be16(h + 2)), no + 2, 2);
        add(i, fmt("Identification: 0x%04x", be16(h + 4)), no + 4, 2);
        const unsigned fl = be16(h + 6);
        add(i, fmt("Flags: %s%s, fragment offset %u", (fl & 0x4000) ? "Don't fragment " : "", (fl & 0x2000) ? "More fragments" : "", (fl & 0x1fff) * 8), no + 6, 2);
        add(i, fmt("Time to live: %u", h[8]), no + 8, 1);
        add(i, fmt("Protocol: %u", h[9]), no + 9, 1);
        add(i, "Source: " + ip->src, no + 12, 4);
        add(i, "Destination: " + ip->dst, no + 16, 4);
    } else {
        const uint8_t* h = d + no;
        DissectNode& i = add(root, "Internet Protocol Version 6, Src: " + ip->src + ", Dst: " + ip->dst, no, ipHdr);
        add(i, fmt("Traffic class / flow label: 0x%08x", be32(h) & 0x0fffffff), no, 4);
        add(i, fmt("Payload length: %u", be16(h + 4)), no + 4, 2);
        add(i, fmt("Next header: %u, hop limit: %u", h[6], h[7]), no + 6, 2);
        add(i, "Source: " + ip->src, no + 8, 16);
        add(i, "Destination: " + ip->dst, no + 24, 16);
        if (ipHdr > 40) add(i, fmt("Extension headers: %zu bytes", ipHdr - 40), no + 40, ipHdr - 40);
    }
    const uint8_t* pl = ip->payload;
    const size_t pn = ip->payloadLen;
    if (ip->fragment && ip->srcPort == 0 && ip->dstPort == 0 && (ip->protocol == 6 || ip->protocol == 17)) {
        add(root, fmt("Fragment of a larger datagram: %zu bytes", pn), l4off, pn);
        return root;
    }
    if (ip->protocol == 6) {
        const uint8_t* th = nullptr;
        size_t hdr = 0;
        for (size_t cand = 20; cand <= 60; cand += 4)
            if (size_t(pl - d) >= cand) {
                const uint8_t* t = pl - cand;
                if (size_t(t[12] >> 4) * 4 == cand && be16(t) == ip->srcPort && be16(t + 2) == ip->dstPort) {
                    th = t;
                    hdr = cand;
                    break;
                }
            }
        if (th) {
            const size_t to = size_t(th - d);
            DissectNode& t = add(root, fmt("Transmission Control Protocol, Src Port: %u, Dst Port: %u", ip->srcPort, ip->dstPort), to, hdr + pn);
            add(t, fmt("Source port: %u", ip->srcPort), to, 2);
            add(t, fmt("Destination port: %u", ip->dstPort), to + 2, 2);
            add(t, fmt("Sequence number: %u", be32(th + 4)), to + 4, 4);
            add(t, fmt("Acknowledgment number: %u", be32(th + 8)), to + 8, 4);
            add(t, fmt("Header length: %zu bytes", hdr), to + 12, 1);
            add(t, "Flags: " + tcpFlags(th[13]), to + 13, 1);
            add(t, fmt("Window: %u", be16(th + 14)), to + 14, 2);
            add(t, fmt("Checksum: 0x%04x", be16(th + 16)), to + 16, 2);
            if (hdr > 20) {
                DissectNode& o = add(t, "Options", to + 20, hdr - 20);
                for (size_t k = 20; k < hdr;) {
                    const uint8_t kind = th[k];
                    if (kind == 0) { add(o, "End of option list", to + k, 1); break; }
                    if (kind == 1) { add(o, "No-operation", to + k, 1); ++k; continue; }
                    if (k + 1 >= hdr || th[k + 1] < 2 || k + th[k + 1] > hdr) break;
                    const size_t len = th[k + 1];
                    std::string s;
                    if (kind == 2 && len == 4) s = fmt("Maximum segment size: %u", be16(th + k + 2));
                    else if (kind == 3 && len == 3) s = fmt("Window scale: %u (×%u)", th[k + 2], 1u << (th[k + 2] > 14 ? 14 : th[k + 2]));
                    else if (kind == 4) s = "SACK permitted";
                    else if (kind == 5) s = "SACK blocks";
                    else if (kind == 8 && len == 10) s = fmt("Timestamps: val %u, echo %u", be32(th + k + 2), be32(th + k + 6));
                    else s = fmt("Option kind %u, length %zu", kind, len);
                    add(o, s, to + k, len);
                    k += len;
                }
            }
            if (pn) add(t, fmt("Payload: %zu bytes", pn), l4off, pn);
        }
    } else if (ip->protocol == 17) {
        const size_t to = l4off - 8;
        DissectNode& u = add(root, fmt("User Datagram Protocol, Src Port: %u, Dst Port: %u", ip->srcPort, ip->dstPort), to, 8 + pn);
        add(u, fmt("Source port: %u", ip->srcPort), to, 2);
        add(u, fmt("Destination port: %u", ip->dstPort), to + 2, 2);
        add(u, fmt("Length: %u", be16(d + to + 4)), to + 4, 2);
        add(u, fmt("Checksum: 0x%04x", be16(d + to + 6)), to + 6, 2);
    } else if (ip->protocol == 1 || ip->protocol == 58) {
        DissectNode& c = add(root, ip->protocol == 1 ? "Internet Control Message Protocol" : "Internet Control Message Protocol v6", l4off, pn);
        if (pn >= 2) {
            add(c, fmt("Type: %u (%s)", pl[0], ip->protocol == 1 ? icmpType(pl[0]) : icmp6Type(pl[0])), l4off, 1);
            add(c, fmt("Code: %u", pl[1]), l4off + 1, 1);
        }
    } else {
        add(root, fmt("IP protocol %u: %zu bytes", ip->protocol, pn), l4off, pn);
    }

    // Application layer.
    const size_t aoff = l4off;
    if (ip->protocol == 17 || ip->protocol == 6) {
        const uint16_t a = ip->srcPort, b = ip->dstPort;
        const bool dnsPorts = a == 53 || b == 53 || a == 5353 || b == 5353 || a == 5355 || b == 5355;
        const uint8_t* ap = pl;
        size_t an = pn, ao = aoff;
        if (dnsPorts && ip->protocol == 6 && an >= 2 && size_t(be16(ap)) + 2 == an) { ap += 2; an -= 2; ao += 2; }
        if (dnsPorts && an >= 12) {
            if (auto m = parseDnsMessage(ap, an)) {
                DissectNode& dn = add(root, "Domain Name System (" + std::string(m->response ? "response" : "query") + ")", ao, an);
                add(dn, fmt("Transaction ID: 0x%04x", m->id), ao, 2);
                add(dn, std::string("Flags: ") + (m->response ? "response" : "query") + (m->authoritative ? ", authoritative" : "") + (m->truncated ? ", truncated" : "") +
                            (m->recursionDesired ? ", recursion desired" : "") + (m->recursionAvailable ? ", recursion available" : "") + ", rcode " + m->rcode, ao + 2, 2);
                DissectNode& q = add(dn, fmt("Questions: %zu", m->questions.size()), ao + 12, 0);
                for (auto& x : m->questions) add(q, x.name + "  type " + x.type, 0, 0);
                DissectNode& an2 = add(dn, fmt("Answers: %zu%s", m->answers.size(), m->partial ? " (partially decoded)" : ""), 0, 0);
                for (auto& x : m->answers) add(an2, fmt("%s  %s  TTL %u  %s", x.name.c_str(), x.type.c_str(), x.ttl, x.data.c_str()), 0, 0);
                add(dn, fmt("Authority records: %u, additional records: %u", m->authorityCount, m->additionalCount), 0, 0);
            }
        } else if (ip->protocol == 6 && pn > 0) {
            std::string sni;
            const std::string t = tlsInfo(pl, pn, &sni);
            if (!t.empty()) {
                DissectNode& tl = add(root, "Transport Layer Security: " + t, aoff, pn);
                add(tl, fmt("Record type %u, version 0x%04x, length %u", pl[0], be16(pl + 1), be16(pl + 3)), aoff, 5);
                if (!sni.empty()) add(tl, "Server Name Indication: " + sni, aoff, 0);
                add(tl, "Application data is encrypted; Gh0st shows only what is sent in clear.", 0, 0);
            } else if (std::string h = httpLine(pl, pn); !h.empty()) {
                DissectNode& ht = add(root, "Hypertext Transfer Protocol (plain text)", aoff, pn);
                add(ht, h, aoff, h.size());
            } else {
                add(root, fmt("Data: %zu bytes", pn), aoff, pn);
            }
        } else if (pn > 0 && ip->protocol == 17) {
            add(root, fmt("Data: %zu bytes", pn), aoff, pn);
        }
    }
    return root;
}

std::string hexDump(const uint8_t* d, size_t n) {
    std::string out;
    for (size_t o = 0; o < n; o += 16) {
        out += fmt("%08zx  ", o);
        for (size_t i = 0; i < 16; ++i) {
            if (o + i < n) out += fmt("%02x ", d[o + i]);
            else out += "   ";
            if (i == 7) out += ' ';
        }
        out += " |";
        for (size_t i = 0; i < 16 && o + i < n; ++i) out += (d[o + i] >= 0x20 && d[o + i] < 0x7f) ? char(d[o + i]) : '.';
        out += "|\n";
    }
    return out;
}

}  // namespace psm::core
